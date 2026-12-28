//! GSS-TSIG (RFC 3645): TKEY negotiation plus per-message TSIG MICs.
//!
//! Compiled against the system GSSAPI when the `gssapi` feature is on.
//! Default builds keep TKEY helpers and return "not compiled" for GSS work.

use crate::inline::dnsmsg::parse_message;
#[cfg(feature = "gssapi")]
use crate::inline::tkey::build_tkey_query;
use crate::inline::tkey::{build_tkey_response, find_tkey, TkeyRr, TKEY_MODE_GSSAPI};
use crate::inline::tsig::{self, TsigContext, TsigFail, VerifyOutcome};
#[cfg(feature = "gssapi")]
use crate::inline::tsig::{TsigAlgorithm, TsigKey};
#[cfg(feature = "gssapi")]
use crate::name::wire::to_wire_name;
#[cfg(feature = "gssapi")]
use anyhow::Context;
use anyhow::{bail, ensure, Result};
#[cfg(feature = "gssapi")]
use std::collections::HashMap;
#[cfg(feature = "gssapi")]
use std::io::{Read, Write};
#[cfg(feature = "gssapi")]
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// TSIG algorithm name used by GSS-TSIG (RFC 3645).
pub const GSS_TSIG_ALG: &str = "gss-tsig.";
/// Windows / AD spelling accepted on inbound messages.
pub const GSS_TSIG_ALG_MS: &str = "gss.microsoft.com.";
#[cfg(feature = "gssapi")]
fn default_fudge() -> u16 {
    crate::tune::gss_fudge_secs()
}
fn context_ttl_secs() -> u32 {
    crate::tune::gss_context_ttl_secs()
}

static DAEMON_GSS: Mutex<Option<GssState>> = Mutex::new(None);

/// Remember the process-wide GSS credentials used for outbound XFR / NOTIFY.
pub fn set_daemon_state(state: GssState) {
    *DAEMON_GSS.lock().unwrap_or_else(|p| p.into_inner()) = Some(state);
}

/// Process-wide GSS credentials (empty when GSS-TSIG is not configured).
pub fn daemon_state() -> GssState {
    DAEMON_GSS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .unwrap_or_default()
}

/// Daemon GSS credentials and negotiated contexts.
#[derive(Clone, Default)]
pub struct GssState {
    inner: Arc<Mutex<GssInner>>,
}

#[derive(Default)]
struct GssInner {
    keytab: Option<std::path::PathBuf>,
    principal: Option<String>,
    service: Option<String>,
    #[cfg(feature = "gssapi")]
    contexts: HashMap<String, GssSession>,
}

#[cfg(feature = "gssapi")]
struct GssSession {
    principal: String,
    expires: u32,
    ctx: GssCtx,
}

#[cfg(feature = "gssapi")]
enum GssCtx {
    Server(libgssapi::context::ServerCtx),
    Client(libgssapi::context::ClientCtx),
}

impl std::fmt::Debug for GssState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GssState").finish()
    }
}

impl GssState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load acceptor / initiator credentials from a keytab.
    pub fn configure(
        &self,
        keytab: Option<std::path::PathBuf>,
        principal: Option<String>,
        service: Option<String>,
    ) -> Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.keytab = keytab;
        g.principal = principal;
        g.service = service;
        #[cfg(feature = "gssapi")]
        {
            if let Some(kt) = &g.keytab {
                std::env::set_var("KRB5_KTNAME", kt);
            }
            if let (Some(kt), Some(princ)) = (&g.keytab, &g.principal) {
                kinit_keytab(kt, princ)?;
            }
        }
        #[cfg(not(feature = "gssapi"))]
        {
            if g.keytab.is_some() {
                bail!("GSS-TSIG requires building with --features gssapi");
            }
        }
        Ok(())
    }

    pub fn enabled(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keytab
            .is_some()
    }

    pub fn service_name(&self) -> String {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.service
            .clone()
            .or_else(|| g.principal.clone())
            .unwrap_or_else(|| "dns@".into())
    }
}

/// True when the message TSIG algorithm is GSS-TSIG.
pub fn message_has_gss_tsig(msg: &[u8]) -> Result<bool> {
    Ok(tsig::peek_tsig_algorithm(msg)?
        .map(|a| is_gss_alg(&a))
        .unwrap_or(false))
}

fn is_gss_alg(alg: &str) -> bool {
    let a = alg.trim_end_matches('.').to_ascii_lowercase();
    a == "gss-tsig" || a == "gss.microsoft.com"
}

/// Handle an inbound TKEY query. Returns the response bytes.
pub fn handle_tkey(state: &GssState, msg: &[u8]) -> Result<Vec<u8>> {
    let parsed = parse_message(msg)?;
    let qname = parsed
        .questions
        .first()
        .map(|q| q.name.clone())
        .unwrap_or_else(|| ".".into());
    let Some(req) = find_tkey(msg)? else {
        bail!("TKEY query missing TKEY RR");
    };
    ensure!(
        req.mode == TKEY_MODE_GSSAPI,
        "TKEY mode {} is not GSS-API",
        req.mode
    );
    ensure!(
        is_gss_alg(&req.algorithm),
        "TKEY algorithm {} is not GSS-TSIG",
        req.algorithm
    );
    #[cfg(not(feature = "gssapi"))]
    {
        let _ = state;
        let rr = TkeyRr {
            name: req.name,
            algorithm: GSS_TSIG_ALG.into(),
            inception: now_unix(),
            expiration: now_unix().saturating_add(context_ttl_secs()),
            mode: TKEY_MODE_GSSAPI,
            error: 20, // BADMODE-ish / notimp mapped by caller if needed
            key: Vec::new(),
            other: Vec::new(),
        };
        build_tkey_response(parsed.id, &qname, 4, &rr)
    }
    #[cfg(feature = "gssapi")]
    {
        accept_tkey(state, parsed.id, &qname, req)
    }
}

/// Verify an inbound GSS-TSIG message. Returns stripped bytes, context, principal.
pub fn verify_inbound(
    state: &GssState,
    msg: &[u8],
) -> Result<(Vec<u8>, VerifyOutcome, Option<String>)> {
    #[cfg(not(feature = "gssapi"))]
    {
        let _ = (state, msg);
        Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::BadKey), None))
    }
    #[cfg(feature = "gssapi")]
    {
        verify_inbound_gss(state, msg)
    }
}

/// Verify a GSS-TSIG response. `prior_mac` is the request MAC, or the previous
/// response MAC when `continued` is set (AXFR/IXFR).
pub fn verify_response(
    state: &GssState,
    msg: &[u8],
    prior_mac: &[u8],
    continued: bool,
) -> Result<(Vec<u8>, Vec<u8>)> {
    #[cfg(not(feature = "gssapi"))]
    {
        let _ = (state, msg, prior_mac, continued);
        bail!("GSS-TSIG requires building with --features gssapi");
    }
    #[cfg(feature = "gssapi")]
    {
        verify_response_gss(state, msg, prior_mac, continued)
    }
}

/// Sign a request with a negotiated GSS-TSIG context.
pub fn sign_request(state: &GssState, msg: Vec<u8>, key_name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    #[cfg(not(feature = "gssapi"))]
    {
        let _ = (state, msg, key_name);
        bail!("GSS-TSIG requires building with --features gssapi");
    }
    #[cfg(feature = "gssapi")]
    {
        sign_gss(state, msg, key_name, None, false, true)
    }
}

/// Sign a response with a negotiated GSS-TSIG context.
pub fn sign_response(
    state: &GssState,
    msg: Vec<u8>,
    ctx: &TsigContext,
    prior_mac: &[u8],
    continued: bool,
) -> Result<(Vec<u8>, Vec<u8>)> {
    #[cfg(not(feature = "gssapi"))]
    {
        let _ = (state, msg, ctx, prior_mac, continued);
        bail!("GSS-TSIG requires building with --features gssapi");
    }
    #[cfg(feature = "gssapi")]
    {
        sign_gss(state, msg, &ctx.key.name, Some(prior_mac), continued, false).map(|(m, mac)| {
            let _ = ctx.original_id;
            (m, mac)
        })
    }
}

/// Client: negotiate a GSS-TSIG context with `server` and return the TKEY name.
pub fn negotiate_client(state: &GssState, server: &str, timeout: Duration) -> Result<String> {
    #[cfg(not(feature = "gssapi"))]
    {
        let _ = (state, server, timeout);
        bail!("GSS-TSIG requires building with --features gssapi");
    }
    #[cfg(feature = "gssapi")]
    {
        negotiate_client_gss(state, server, timeout)
    }
}

fn now_unix() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

#[cfg(feature = "gssapi")]
fn gss_variables(key_name: &str, time_signed: u64, fudge: u16) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    v.extend(to_wire_name(key_name)?);
    v.extend_from_slice(&crate::inline::tsig::CLASS_ANY.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v.extend(to_wire_name(GSS_TSIG_ALG)?);
    let time_hi = ((time_signed >> 32) & 0xffff) as u16;
    let time_lo = (time_signed & 0xffff_ffff) as u32;
    v.extend_from_slice(&time_hi.to_be_bytes());
    v.extend_from_slice(&time_lo.to_be_bytes());
    v.extend_from_slice(&fudge.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    Ok(v)
}

#[cfg(feature = "gssapi")]
fn mac_input(
    message: &[u8],
    key_name: &str,
    time_signed: u64,
    fudge: u16,
    prior: Option<&[u8]>,
    continued: bool,
    prior_len_prefix: bool,
) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    if let Some(mac) = prior {
        // RFC 8945 prefixes the prior MAC with a 16-bit length. Samba AD
        // GSS-TSIG digests the raw MAC bytes instead.
        if prior_len_prefix {
            data.extend_from_slice(&(mac.len() as u16).to_be_bytes());
        }
        data.extend_from_slice(mac);
    }
    data.extend_from_slice(message);
    if continued {
        let time_hi = ((time_signed >> 32) & 0xffff) as u16;
        let time_lo = (time_signed & 0xffff_ffff) as u32;
        data.extend_from_slice(&time_hi.to_be_bytes());
        data.extend_from_slice(&time_lo.to_be_bytes());
        data.extend_from_slice(&fudge.to_be_bytes());
    } else {
        data.extend(gss_variables(key_name, time_signed, fudge)?);
    }
    Ok(data)
}

#[cfg(feature = "gssapi")]
fn append_gss_tsig(
    msg: &mut Vec<u8>,
    key_name: &str,
    time_signed: u64,
    mac: &[u8],
    original_id: u16,
) -> Result<()> {
    ensure!(msg.len() >= 12, "message too short");
    let ar = u16::from_be_bytes([msg[10], msg[11]]);
    msg[10..12].copy_from_slice(&(ar + 1).to_be_bytes());
    msg.extend(to_wire_name(key_name)?);
    msg.extend_from_slice(&tsig::T_TSIG.to_be_bytes());
    msg.extend_from_slice(&tsig::CLASS_ANY.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    let mut rdata = Vec::new();
    rdata.extend(to_wire_name(GSS_TSIG_ALG)?);
    let time_hi = ((time_signed >> 32) & 0xffff) as u16;
    let time_lo = (time_signed & 0xffff_ffff) as u32;
    rdata.extend_from_slice(&time_hi.to_be_bytes());
    rdata.extend_from_slice(&time_lo.to_be_bytes());
    rdata.extend_from_slice(&default_fudge().to_be_bytes());
    rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    rdata.extend_from_slice(mac);
    rdata.extend_from_slice(&original_id.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.extend_from_slice(&rdata);
    Ok(())
}

#[cfg(feature = "gssapi")]
fn dummy_key(name: &str) -> TsigKey {
    TsigKey::new(name, TsigAlgorithm::HmacSha256, vec![0; 32])
}

#[cfg(feature = "gssapi")]
fn kinit_keytab(keytab: &std::path::Path, principal: &str) -> Result<()> {
    let cc = std::env::temp_dir().join(format!("dwg-gss-{}.ccache", std::process::id()));
    std::env::set_var("KRB5CCNAME", format!("FILE:{}", cc.display()));
    match std::process::Command::new("kinit")
        .args([
            "-k",
            "-t",
            &keytab.display().to_string(),
            "-c",
            &format!("FILE:{}", cc.display()),
            principal,
        ])
        .status()
    {
        Ok(status) => {
            ensure!(status.success(), "kinit -k failed for {principal}");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Acceptor can still use KRB5_KTNAME; initiator needs a TGT later.
        }
        Err(e) => return Err(e).context("running kinit for GSS-TSIG keytab"),
    }
    Ok(())
}

#[cfg(feature = "gssapi")]
fn krb5_mechs() -> Result<libgssapi::oid::OidSet> {
    libgssapi::oid::OidSet::singleton(libgssapi::oid::GSS_MECH_KRB5)
        .map_err(|e| anyhow::anyhow!("GSS mech: {e}"))
}

#[cfg(feature = "gssapi")]
fn accept_tkey(state: &GssState, id: u16, qname: &str, req: TkeyRr) -> Result<Vec<u8>> {
    use libgssapi::context::{SecurityContext, ServerCtx};
    use libgssapi::credential::{Cred, CredUsage};
    use libgssapi::name::Name;
    use libgssapi::oid::GSS_NT_KRB5_PRINCIPAL;

    let mut g = state.inner.lock().unwrap_or_else(|p| p.into_inner());
    ensure!(g.keytab.is_some(), "GSS-TSIG acceptor is not configured");
    if let Some(kt) = &g.keytab {
        std::env::set_var("KRB5_KTNAME", kt);
    }
    let cred = if let Some(princ) = &g.principal {
        let name = Name::new(princ.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL))
            .map_err(|e| anyhow::anyhow!("GSS name: {e}"))?;
        Some(
            Cred::acquire(Some(&name), None, CredUsage::Accept, Some(&krb5_mechs()?))
                .map_err(|e| anyhow::anyhow!("GSS acquire: {e}"))?,
        )
    } else {
        Some(
            Cred::acquire(None, None, CredUsage::Accept, Some(&krb5_mechs()?))
                .map_err(|e| anyhow::anyhow!("GSS acquire: {e}"))?,
        )
    };
    let mut ctx = match g.contexts.get_mut(&req.name) {
        Some(sess) => match &mut sess.ctx {
            GssCtx::Server(c) => {
                // Continue an in-progress negotiation on a fresh ctx if complete.
                if c.is_complete() {
                    ServerCtx::new(cred)
                } else {
                    // Can't move out easily; start a new server ctx.
                    ServerCtx::new(cred)
                }
            }
            GssCtx::Client(_) => ServerCtx::new(cred),
        },
        None => ServerCtx::new(cred),
    };
    let out_tok = ctx
        .step(&req.key, None)
        .map_err(|e| anyhow::anyhow!("GSS accept: {e}"))?;
    let now = now_unix();
    let principal = if ctx.is_complete() {
        ctx.source_name()
            .ok()
            .and_then(|n| n.display_name().ok())
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let reply_tok = out_tok.map(|b| b.to_vec()).unwrap_or_default();
    if ctx.is_complete() {
        g.contexts.insert(
            req.name.clone(),
            GssSession {
                principal: principal.clone(),
                expires: now.saturating_add(context_ttl_secs()),
                ctx: GssCtx::Server(ctx),
            },
        );
    }
    let rr = TkeyRr {
        name: req.name,
        algorithm: GSS_TSIG_ALG.into(),
        inception: now,
        expiration: now.saturating_add(context_ttl_secs()),
        mode: TKEY_MODE_GSSAPI,
        error: 0,
        key: reply_tok,
        other: Vec::new(),
    };
    build_tkey_response(id, qname, 0, &rr)
}

#[cfg(feature = "gssapi")]
fn verify_inbound_gss(
    state: &GssState,
    msg: &[u8],
) -> Result<(Vec<u8>, VerifyOutcome, Option<String>)> {
    use libgssapi::context::SecurityContext;
    let Some((key_name, time_signed, fudge, mac, original_id, rr_start)) =
        tsig::peek_tsig_parts(msg)?
    else {
        return Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::Missing), None));
    };
    let now = tsig::now_unix_pub();
    if now.abs_diff(time_signed) > u64::from(fudge) {
        return Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::BadTime), None));
    }
    let mut stripped = msg[..rr_start].to_vec();
    ensure!(stripped.len() >= 12, "stripped message too short");
    let ar = u16::from_be_bytes([stripped[10], stripped[11]]);
    ensure!(ar >= 1, "ARCOUNT");
    stripped[10..12].copy_from_slice(&(ar - 1).to_be_bytes());
    stripped[0..2].copy_from_slice(&original_id.to_be_bytes());
    let input = mac_input(&stripped, &key_name, time_signed, fudge, None, false, true)?;
    let mut g = state.inner.lock().unwrap_or_else(|p| p.into_inner());
    let Some(sess) = g.contexts.get_mut(&key_name) else {
        return Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::BadKey), None));
    };
    if now_unix() > sess.expires {
        g.contexts.remove(&key_name);
        return Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::BadKey), None));
    }
    let ok = match &mut sess.ctx {
        GssCtx::Server(c) => c.verify_mic(&input, &mac).is_ok(),
        GssCtx::Client(c) => c.verify_mic(&input, &mac).is_ok(),
    };
    if !ok {
        return Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::BadSig), None));
    }
    let principal = sess.principal.clone();
    Ok((
        stripped,
        VerifyOutcome::Signed(TsigContext {
            key: dummy_key(&key_name),
            request_mac: mac,
            original_id,
            gss: true,
        }),
        Some(principal),
    ))
}

#[cfg(feature = "gssapi")]
fn verify_response_gss(
    state: &GssState,
    msg: &[u8],
    prior_mac: &[u8],
    continued: bool,
) -> Result<(Vec<u8>, Vec<u8>)> {
    use libgssapi::context::SecurityContext;
    let Some((key_name, time_signed, fudge, mac, original_id, rr_start)) =
        tsig::peek_tsig_parts(msg)?
    else {
        bail!("response missing GSS-TSIG");
    };
    let now = tsig::now_unix_pub();
    ensure!(
        now.abs_diff(time_signed) <= u64::from(fudge),
        "GSS-TSIG BADTIME"
    );
    let mut stripped = msg[..rr_start].to_vec();
    ensure!(stripped.len() >= 12, "stripped message too short");
    let ar = u16::from_be_bytes([stripped[10], stripped[11]]);
    ensure!(ar >= 1, "ARCOUNT");
    stripped[10..12].copy_from_slice(&(ar - 1).to_be_bytes());
    stripped[0..2].copy_from_slice(&original_id.to_be_bytes());

    let mut g = state.inner.lock().unwrap_or_else(|p| p.into_inner());
    let Some(sess) = g.contexts.get_mut(&key_name) else {
        bail!("no GSS-TSIG context {key_name}");
    };
    if now_unix() > sess.expires {
        g.contexts.remove(&key_name);
        bail!("GSS-TSIG context expired");
    }
    // RFC 8945 length-prefixed prior MAC first; Samba AD omits the length.
    for prefix in [true, false] {
        let input = mac_input(
            &stripped,
            &key_name,
            time_signed,
            fudge,
            Some(prior_mac),
            continued,
            prefix,
        )?;
        let ok = match &mut sess.ctx {
            GssCtx::Server(c) => c.verify_mic(&input, &mac).is_ok(),
            GssCtx::Client(c) => c.verify_mic(&input, &mac).is_ok(),
        };
        if ok {
            return Ok((stripped, mac));
        }
    }
    bail!("GSS-TSIG response failed: BadSig");
}

#[cfg(feature = "gssapi")]
fn sign_gss(
    state: &GssState,
    mut msg: Vec<u8>,
    key_name: &str,
    prior: Option<&[u8]>,
    continued: bool,
    request: bool,
) -> Result<(Vec<u8>, Vec<u8>)> {
    use libgssapi::context::SecurityContext;
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let time = tsig::now_unix_pub();
    let input = mac_input(
        &msg,
        key_name,
        time,
        default_fudge(),
        prior,
        continued,
        true,
    )?;
    let mut g = state.inner.lock().unwrap_or_else(|p| p.into_inner());
    let sess = g
        .contexts
        .get_mut(key_name)
        .with_context(|| format!("no GSS-TSIG context {key_name}"))?;
    let mac = match &mut sess.ctx {
        GssCtx::Server(c) => c
            .get_mic(&input)
            .map_err(|e| anyhow::anyhow!("GSS get_mic: {e}"))?
            .to_vec(),
        GssCtx::Client(c) => c
            .get_mic(&input)
            .map_err(|e| anyhow::anyhow!("GSS get_mic: {e}"))?
            .to_vec(),
    };
    let _ = request;
    append_gss_tsig(&mut msg, key_name, time, &mac, id)?;
    Ok((msg, mac))
}

#[cfg(feature = "gssapi")]
fn negotiate_client_gss(state: &GssState, server: &str, timeout: Duration) -> Result<String> {
    use libgssapi::context::{ClientCtx, CtxFlags, SecurityContext};
    use libgssapi::credential::{Cred, CredUsage};
    use libgssapi::name::Name;
    use libgssapi::oid::{GSS_MECH_KRB5, GSS_NT_HOSTBASED_SERVICE};

    let service = state.service_name();
    let target = Name::new(service.as_bytes(), Some(GSS_NT_HOSTBASED_SERVICE))
        .map_err(|e| anyhow::anyhow!("GSS target: {e}"))?;
    let cred = Cred::acquire(None, None, CredUsage::Initiate, Some(&krb5_mechs()?))
        .map_err(|e| anyhow::anyhow!("GSS client cred: {e}"))?;
    let mut ctx = ClientCtx::new(
        Some(cred),
        target,
        CtxFlags::GSS_C_MUTUAL_FLAG | CtxFlags::GSS_C_INTEG_FLAG,
        Some(GSS_MECH_KRB5),
    );
    let key_name = format!(
        "{:08x}.gss.dwg.",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u32)
            .unwrap_or(1)
    );
    let mut stream = {
        let connect_secs = crate::tune::gss_connect_timeout_secs();
        if connect_secs == 0 {
            TcpStream::connect(server).with_context(|| format!("connect {server}"))?
        } else {
            TcpStream::connect_timeout(
                &server
                    .to_socket_addrs()
                    .with_context(|| format!("resolve {server}"))?
                    .next()
                    .with_context(|| format!("resolve {server}: no address"))?,
                Duration::from_secs(connect_secs),
            )
            .with_context(|| format!("connect {server}"))?
        }
    };
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut in_tok: Option<Vec<u8>> = None;
    let mut id = 1u16;
    loop {
        let out = ctx
            .step(in_tok.as_deref(), None)
            .map_err(|e| anyhow::anyhow!("GSS init: {e}"))?;
        let Some(tok) = out else {
            break;
        };
        let now = now_unix();
        let rr = TkeyRr {
            name: key_name.clone(),
            algorithm: GSS_TSIG_ALG.into(),
            inception: now,
            expiration: now.saturating_add(context_ttl_secs()),
            mode: TKEY_MODE_GSSAPI,
            error: 0,
            key: tok.to_vec(),
            other: Vec::new(),
        };
        let q = build_tkey_query(id, &rr)?;
        id = id.wrapping_add(1);
        stream.write_all(&(q.len() as u16).to_be_bytes())?;
        stream.write_all(&q)?;
        stream.flush()?;
        let mut lenb = [0u8; 2];
        stream.read_exact(&mut lenb)?;
        let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
        stream.read_exact(&mut body)?;
        let resp = find_tkey(&body)?.context("TKEY response missing TKEY")?;
        ensure!(resp.error == 0, "TKEY error {}", resp.error);
        in_tok = Some(resp.key);
        if ctx.is_complete() && in_tok.as_ref().map(|t| t.is_empty()).unwrap_or(true) {
            break;
        }
    }
    // One extra step if the server sent a final token after client thought it was done.
    if !ctx.is_complete() {
        let _ = ctx
            .step(in_tok.as_deref(), None)
            .map_err(|e| anyhow::anyhow!("GSS init finish: {e}"))?;
    }
    ensure!(ctx.is_complete(), "GSS-TSIG negotiation did not complete");
    let principal = ctx
        .source_name()
        .ok()
        .and_then(|n| n.display_name().ok())
        .and_then(|b| String::from_utf8(b.to_vec()).ok())
        .unwrap_or_default();
    let mut g = state.inner.lock().unwrap_or_else(|p| p.into_inner());
    g.contexts.insert(
        key_name.clone(),
        GssSession {
            principal,
            expires: now_unix().saturating_add(context_ttl_secs()),
            ctx: GssCtx::Client(ctx),
        },
    );
    Ok(key_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::tkey::{build_tkey_query, TkeyRr, TKEY_MODE_GSSAPI};

    #[test]
    fn tkey_without_gssapi_or_unconfigured_returns_response() {
        let rr = TkeyRr {
            name: "abcd.gss.example.".into(),
            algorithm: GSS_TSIG_ALG.into(),
            inception: 1,
            expiration: 2,
            mode: TKEY_MODE_GSSAPI,
            error: 0,
            key: b"token".to_vec(),
            other: Vec::new(),
        };
        let q = build_tkey_query(7, &rr).unwrap();
        let result = handle_tkey(&GssState::new(), &q);
        #[cfg(not(feature = "gssapi"))]
        {
            let resp = result.unwrap();
            let parsed = find_tkey(&resp).unwrap().unwrap();
            assert_eq!(parsed.mode, TKEY_MODE_GSSAPI);
            assert_ne!(parsed.error, 0);
        }
        #[cfg(feature = "gssapi")]
        {
            assert!(result.is_err(), "unconfigured acceptor must refuse TKEY");
        }
    }

    #[test]
    fn microsoft_algorithm_is_accepted() {
        assert!(is_gss_alg("gss-tsig."));
        assert!(is_gss_alg("GSS.MICROSOFT.COM."));
        assert!(!is_gss_alg("hmac-sha256."));
    }

    #[cfg(feature = "gssapi")]
    #[test]
    fn mit_kerberos_negotiate_and_mic() {
        if !mit_kdc_available() {
            eprintln!("skip: MIT Kerberos KDC tools are not installed");
            return;
        }
        mit_round_trip().expect("MIT Kerberos GSS-TSIG round trip");
    }

    #[cfg(feature = "gssapi")]
    fn mit_kdc_available() -> bool {
        ["krb5kdc", "kdb5_util", "kadmin.local", "kinit", "ktutil"]
            .iter()
            .all(|c| {
                std::process::Command::new("sh")
                    .args(["-c", &format!("command -v {c}")])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            })
    }

    #[cfg(feature = "gssapi")]
    fn mit_round_trip() -> Result<()> {
        use std::fs;
        use std::net::TcpListener;
        use std::process::{Command, Stdio};
        use std::thread;
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!("dwg-gss-kdc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let realm = "DWG.TEST";
        let krb5_conf = dir.join("krb5.conf");
        let kdc_conf = dir.join("kdc.conf");
        let acl = dir.join("kadm5.acl");
        let stash = dir.join("stash");
        let keytab = dir.join("dns.keytab");
        let kdc_port = {
            let l = TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        fs::write(
            &krb5_conf,
            format!(
                "[libdefaults]\n default_realm = {realm}\n dns_lookup_kdc = false\n\
                 [realms]\n {realm} = {{\n  kdc = 127.0.0.1:{kdc_port}\n  admin_server = 127.0.0.1:{kdc_port}\n }}\n"
            ),
        )?;
        fs::write(
            &kdc_conf,
            format!(
                "[kdcdefaults]\n kdc_ports = {kdc_port}\n kdc_tcp_ports = {kdc_port}\n\
                 [realms]\n {realm} = {{\n  database_name = {db}\n  acl_file = {acl}\n  \
                 key_stash_file = {stash}\n  max_life = 1d\n  max_renewable_life = 1d\n }}\n",
                db = dir.join("principal").display(),
                acl = acl.display(),
                stash = stash.display(),
            ),
        )?;
        fs::write(&acl, "*/admin *\n")?;
        std::env::set_var("KRB5_CONFIG", &krb5_conf);
        std::env::set_var("KRB5_KDC_PROFILE", &kdc_conf);
        let status = Command::new("kdb5_util")
            .args(["create", "-s", "-P", "masterpassword"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .context("kdb5_util create")?;
        ensure!(status.success(), "kdb5_util create failed");
        for princ in [format!("DNS/localhost@{realm}"), format!("signer@{realm}")] {
            let st = Command::new("kadmin.local")
                .args(["-q", &format!("addprinc -randkey {princ}")])
                .stdout(Stdio::null())
                .status()?;
            ensure!(st.success(), "addprinc {princ}");
        }
        let st = Command::new("kadmin.local")
            .args([
                "-q",
                &format!("ktadd -k {} DNS/localhost@{realm}", keytab.display()),
            ])
            .stdout(Stdio::null())
            .status()?;
        ensure!(st.success(), "ktadd DNS/localhost");
        let client_kt = dir.join("client.keytab");
        let st = Command::new("kadmin.local")
            .args([
                "-q",
                &format!("ktadd -k {} signer@{realm}", client_kt.display()),
            ])
            .stdout(Stdio::null())
            .status()?;
        ensure!(st.success(), "ktadd signer");

        let mut kdc = Command::new("krb5kdc")
            .args(["-n"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("start krb5kdc")?;
        thread::sleep(Duration::from_millis(400));

        let result = (|| -> Result<()> {
            let server = GssState::new();
            server.configure(
                Some(keytab.clone()),
                Some(format!("DNS/localhost@{realm}")),
                Some("dns@localhost".into()),
            )?;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let srv = server.clone();
            let handle = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
                loop {
                    let mut lenb = [0u8; 2];
                    if stream.read_exact(&mut lenb).is_err() {
                        break;
                    }
                    let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
                    if stream.read_exact(&mut body).is_err() {
                        break;
                    }
                    let reply = handle_tkey(&srv, &body).unwrap_or_else(|_| Vec::new());
                    if reply.is_empty() {
                        break;
                    }
                    let _ = stream.write_all(&(reply.len() as u16).to_be_bytes());
                    let _ = stream.write_all(&reply);
                    let _ = stream.flush();
                    if find_tkey(&reply)
                        .ok()
                        .flatten()
                        .map(|t| t.error == 0 && !t.key.is_empty() || t.error == 0)
                        .unwrap_or(false)
                    {
                        // Keep the socket open for a possible second TKEY round.
                    }
                }
            });

            let client = GssState::new();
            client.configure(
                Some(client_kt),
                Some(format!("signer@{realm}")),
                Some("dns@localhost".into()),
            )?;
            set_daemon_state(client.clone());
            let key_name = negotiate_client(&client, &addr.to_string(), Duration::from_secs(5))?;
            let mut msg = vec![0u8; 12];
            msg[0] = 0x12;
            msg[1] = 0x34;
            let (signed, _) = sign_request(&client, msg, &key_name)?;
            let (stripped, outcome, princ) = verify_inbound(&server, &signed)?;
            ensure!(stripped.len() >= 12, "stripped");
            match outcome {
                VerifyOutcome::Signed(ctx) => ensure!(ctx.gss, "expected GSS context"),
                other => bail!("verify failed: {other:?}"),
            }
            ensure!(
                princ
                    .as_deref()
                    .map(|p| p.to_ascii_lowercase().contains("signer"))
                    .unwrap_or(false),
                "principal {princ:?}"
            );
            drop(handle);
            Ok(())
        })();
        let _ = kdc.kill();
        let _ = kdc.wait();
        let _ = fs::remove_dir_all(&dir);
        result
    }
}
