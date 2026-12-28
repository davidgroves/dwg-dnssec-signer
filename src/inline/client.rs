//! TCP DNS client helpers (AXFR pull, SOA query), optional TSIG and XoT.

use crate::inline::dnsmsg::{
    build_response, parse_message, Question, CLASS_IN, OPCODE_QUERY, QTYPE_AXFR, QTYPE_SOA,
    RCODE_NOERROR,
};
use crate::inline::tls::{self, ClientTlsOpts};
use crate::inline::tsig::{self, TsigKey};
use crate::inline::view::WireRr;
use crate::rr::types;
use anyhow::{bail, ensure, Context, Result};
use rustls::ClientConnection;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};

static XFR_KEEPALIVE: AtomicBool = AtomicBool::new(true);
static XFR_PAD_BLOCK: AtomicU16 = AtomicU16::new(468);

/// Daemon config for outbound XFR keepalive and encrypted padding.
pub fn configure_xfr_companions(keepalive: bool, pad_block: u16) {
    XFR_KEEPALIVE.store(keepalive, Ordering::Relaxed);
    XFR_PAD_BLOCK.store(pad_block, Ordering::Relaxed);
}

fn decorate_xfr_query(msg: &mut Vec<u8>, tls: bool, tsig: Option<&TsigKey>) -> Result<()> {
    if XFR_KEEPALIVE.load(Ordering::Relaxed) {
        crate::inline::dnsmsg::append_tcp_keepalive_query(msg)?;
    }
    let block = XFR_PAD_BLOCK.load(Ordering::Relaxed);
    if tls && block > 0 {
        let trailer = match tsig {
            Some(key) => tsig::tsig_rr_wire_len(key)?,
            None => 0,
        };
        crate::inline::dnsmsg::pad_message_to_block_trailer(msg, block as usize, trailer)?;
    }
    Ok(())
}

/// Cap for AXFR/IXFR answers collected into RAM. Spool ingest uses
/// [`crate::tune::xfr_spool_record_cap`].
fn max_in_memory_xfr_records() -> usize {
    crate::tune::xfr_ram_record_cap()
}

/// How to reach an upstream for XFR.
#[derive(Clone, Debug, Default)]
pub struct ConnectOpts {
    pub tls: bool,
    pub tls_opts: ClientTlsOpts,
    /// Optional SIG(0) key used to sign outbound queries and XFR.
    pub sig0: Option<crate::inline::sig0::Sig0Key>,
    /// Negotiate GSS-TSIG with the daemon keytab before signing (RFC 3645).
    pub gss: bool,
}

#[allow(clippy::large_enum_variant)] // one short-lived stream per connection
enum DnsStream {
    Plain(TcpStream),
    Tls(rustls::StreamOwned<ClientConnection, TcpStream>),
}

impl Read for DnsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl DnsStream {
    fn path_probe(&self) -> Option<crate::inline::xfr_session::PathProbe> {
        match self {
            Self::Plain(s) => crate::inline::xfr_session::PathProbe::from_tcp(s),
            Self::Tls(s) => crate::inline::xfr_session::PathProbe::from_tcp(s.get_ref()),
        }
    }

    fn transport(&self) -> crate::inline::xfr_session::XfrTransport {
        match self {
            Self::Plain(_) => crate::inline::xfr_session::XfrTransport::Tcp,
            Self::Tls(_) => crate::inline::xfr_session::XfrTransport::Xot,
        }
    }
}

impl Write for DnsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

fn connect_plain(addr: SocketAddr) -> Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&addr, crate::tune::xfr_connect_timeout())
        .with_context(|| format!("connect upstream {addr}"))?;
    stream
        .set_read_timeout(Some(crate::tune::xfr_io_timeout()))
        .ok();
    stream
        .set_write_timeout(Some(crate::tune::xfr_io_timeout()))
        .ok();
    Ok(stream)
}

fn connect(host_port: &str, opts: &ConnectOpts) -> Result<DnsStream> {
    let addrs = crate::inline::dns_target::resolve_target(
        host_port,
        crate::inline::dns_target::DEFAULT_DNS_PORT,
    )
    .with_context(|| format!("resolve upstream {host_port}"))?;
    anyhow::ensure!(
        !addrs.is_empty(),
        "upstream {host_port} resolved to no addresses"
    );
    let mut last_err = None;
    let mut tcp = None;
    for addr in addrs {
        match connect_plain(addr) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        last_err.unwrap_or_else(|| anyhow::anyhow!("connect upstream {host_port}"))
    })?;
    if !opts.tls {
        return Ok(DnsStream::Plain(tcp));
    }
    let cfg = tls::build_client_config(&opts.tls_opts)?;
    // Keep the configured hostname for SNI when the operator did not override it.
    let server_name = tls::server_name_for(host_port, opts.tls_opts.server_name.as_deref())?;
    let conn = ClientConnection::new(cfg, server_name).context("TLS client connection")?;
    Ok(DnsStream::Tls(rustls::StreamOwned::new(conn, tcp)))
}

fn write_msg(stream: &mut impl Write, msg: &[u8]) -> Result<()> {
    ensure!(msg.len() <= u16::MAX as usize, "message too large");
    stream.write_all(&(msg.len() as u16).to_be_bytes())?;
    stream.write_all(msg)?;
    stream.flush()?;
    Ok(())
}

fn read_msg(stream: &mut impl Read) -> Result<Vec<u8>> {
    let mut lenb = [0u8; 2];
    stream.read_exact(&mut lenb).context("read len")?;
    let mut buf = vec![0u8; u16::from_be_bytes(lenb) as usize];
    stream.read_exact(&mut buf).context("read body")?;
    Ok(buf)
}

fn query_bytes(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let q = Question {
        name: name.to_string(),
        qtype,
        qclass: CLASS_IN,
    };
    let mut msg = build_response(id, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[])?;
    msg[2] &= !0x80;
    Ok(msg)
}

fn sign_outbound(
    msg: Vec<u8>,
    tsig: Option<&TsigKey>,
    sig0: Option<&crate::inline::sig0::Sig0Key>,
    gss_key: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    if tsig.is_some() && sig0.is_some() {
        bail!("TSIG and SIG(0) cannot both sign the same request");
    }
    if gss_key.is_some() && (tsig.is_some() || sig0.is_some()) {
        bail!("GSS-TSIG cannot be combined with TSIG or SIG(0) on the same request");
    }
    if let Some(key) = tsig {
        tsig::sign_request(msg, key)
    } else if let Some(key) = sig0 {
        Ok((crate::inline::sig0::sign_request(msg, key)?, Vec::new()))
    } else if let Some(name) = gss_key {
        crate::inline::gss_tsig::sign_request(&crate::inline::gss_tsig::daemon_state(), msg, name)
    } else {
        Ok((msg, Vec::new()))
    }
}

fn negotiate_gss(addr: &str, opts: &ConnectOpts) -> Result<Option<String>> {
    if !opts.gss {
        return Ok(None);
    }
    let name = crate::inline::gss_tsig::negotiate_client(
        &crate::inline::gss_tsig::daemon_state(),
        addr,
        crate::tune::xfr_io_timeout(),
    )?;
    Ok(Some(name))
}

fn send_query_opts(
    stream: &mut impl Write,
    id: u16,
    zone: &str,
    qtype: u16,
    tsig: Option<&TsigKey>,
    tls: bool,
    sig0: Option<&crate::inline::sig0::Sig0Key>,
    gss_key: Option<&str>,
) -> Result<Vec<u8>> {
    let mut msg = query_bytes(id, zone, qtype)?;
    if qtype == QTYPE_AXFR {
        decorate_xfr_query(&mut msg, tls, tsig)?;
    }
    let (wire, mac) = sign_outbound(msg, tsig, sig0, gss_key)?;
    write_msg(stream, &wire)?;
    Ok(mac)
}

fn read_answer(
    stream: &mut impl Read,
    tsig: Option<&TsigKey>,
    prior_mac: &mut Vec<u8>,
    continued: &mut bool,
    gss_key: Option<&str>,
) -> Result<crate::inline::dnsmsg::ParsedMessage> {
    read_answer_signed(stream, tsig, prior_mac, continued, gss_key).map(|(p, _)| p)
}

/// Read one TCP DNS message. When TSIG is in use, the first response must be
/// signed; later AXFR/IXFR messages may omit TSIG (RFC 8945 / BIND). Unsigned
/// intermediates leave `prior_mac` unchanged so the next signed message still
/// chains from the last MAC.
fn read_answer_signed(
    stream: &mut impl Read,
    tsig: Option<&TsigKey>,
    prior_mac: &mut Vec<u8>,
    continued: &mut bool,
    gss_key: Option<&str>,
) -> Result<(crate::inline::dnsmsg::ParsedMessage, bool)> {
    let body = read_msg(stream)?;
    let mut signed = false;
    let body = if gss_key.is_some() {
        if crate::inline::gss_tsig::message_has_gss_tsig(&body)? {
            signed = true;
            ensure!(
                !prior_mac.is_empty(),
                "missing request MAC for GSS-TSIG verify"
            );
            let (stripped, mac) = crate::inline::gss_tsig::verify_response(
                &crate::inline::gss_tsig::daemon_state(),
                &body,
                prior_mac,
                *continued,
            )?;
            *prior_mac = mac;
            stripped
        } else {
            let rcode = if body.len() >= 4 { body[3] & 0x0f } else { 0 };
            ensure!(*continued || rcode != 0, "response missing GSS-TSIG");
            body
        }
    } else if let Some(key) = tsig {
        ensure!(!prior_mac.is_empty(), "missing request MAC for TSIG verify");
        if tsig::message_has_tsig(&body)? {
            signed = true;
            let (stripped, mac) = tsig::verify_response(&body, key, prior_mac, *continued)?;
            *prior_mac = mac;
            stripped
        } else {
            // Unsigned error replies (SERVFAIL/REFUSED) are not TSIG-signed.
            // Surface the rcode instead of reporting a missing TSIG.
            let rcode = if body.len() >= 4 { body[3] & 0x0f } else { 0 };
            ensure!(*continued || rcode != 0, "response missing TSIG");
            body
        }
    } else {
        body
    };
    if tsig.is_some() || gss_key.is_some() {
        *continued = true;
    }
    Ok((parse_message(&body)?, signed))
}

/// Fetch current SOA serial from upstream over TCP (or XoT).
pub fn query_soa_serial(addr: &str, zone: &str, tsig: Option<&TsigKey>) -> Result<(u32, WireRr)> {
    query_soa_serial_opts(addr, zone, tsig, &ConnectOpts::default())
}

pub fn query_soa_serial_opts(
    addr: &str,
    zone: &str,
    tsig: Option<&TsigKey>,
    opts: &ConnectOpts,
) -> Result<(u32, WireRr)> {
    let mut stream = connect(addr, opts)?;
    let gss_key = negotiate_gss(addr, opts)?;
    let mut prior = send_query_opts(
        &mut stream,
        1,
        zone,
        QTYPE_SOA,
        tsig,
        opts.tls,
        opts.sig0.as_ref(),
        gss_key.as_deref(),
    )?;
    let mut continued = false;
    let p = read_answer(
        &mut stream,
        tsig,
        &mut prior,
        &mut continued,
        gss_key.as_deref(),
    )?;
    ensure!(
        p.flags & 0x0f == RCODE_NOERROR as u16,
        "SOA query rcode {}",
        p.flags & 0x0f
    );
    let soa = p
        .answers
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .context("no SOA in answer")?;
    let serial = soa_serial_from_rdata(&soa.rdata)?;
    Ok((serial, soa.to_wire_rr()))
}

/// Pull a full AXFR; returns all RRs including bookend SOAs.
pub fn axfr_pull(addr: &str, zone: &str, tsig: Option<&TsigKey>) -> Result<Vec<WireRr>> {
    axfr_pull_opts(addr, zone, tsig, &ConnectOpts::default())
}

/// Stream a TCP AXFR, invoking `on_rr` for each answer RR (including bookend SOAs).
///
/// One DNS message is held in RAM at a time. TSIG, when set, signs the query
/// and verifies signed responses (BIND may omit TSIG on intermediate messages).
pub fn axfr_pull_each(
    addr: &str,
    zone: &str,
    tsig: Option<&TsigKey>,
    mut on_rr: impl FnMut(WireRr) -> Result<()>,
) -> Result<usize> {
    axfr_pull_each_progress(
        addr,
        zone,
        tsig,
        &ConnectOpts::default(),
        None,
        crate::tune::xfr_spool_record_cap(),
        &mut on_rr,
    )
}

fn axfr_pull_each_in_memory(
    addr: &str,
    zone: &str,
    tsig: Option<&TsigKey>,
    opts: &ConnectOpts,
    mut on_rr: impl FnMut(WireRr) -> Result<()>,
) -> Result<usize> {
    axfr_pull_each_progress(
        addr,
        zone,
        tsig,
        opts,
        None,
        max_in_memory_xfr_records(),
        &mut on_rr,
    )
}

fn axfr_pull_each_progress(
    addr: &str,
    zone: &str,
    tsig: Option<&TsigKey>,
    opts: &ConnectOpts,
    progress: Option<&crate::inline::xfr_session::XfrHandle>,
    max_records: usize,
    on_rr: &mut dyn FnMut(WireRr) -> Result<()>,
) -> Result<usize> {
    let mut stream = connect(addr, opts)?;
    let gss_key = negotiate_gss(addr, opts)?;
    if let Some(h) = progress {
        if let Some(p) = stream.path_probe() {
            h.set_path(p);
        }
        h.set_transport(stream.transport());
        h.set_phase(crate::inline::xfr_session::XfrPhase::Fetching);
    }
    let mut prior = send_query_opts(
        &mut stream,
        2,
        zone,
        QTYPE_AXFR,
        tsig,
        opts.tls,
        opts.sig0.as_ref(),
        gss_key.as_deref(),
    )?;

    let mut n = 0usize;
    let mut saw_first_soa = false;
    let mut continued = false;
    loop {
        let t0 = std::time::Instant::now();
        let (p, signed) = read_answer_signed(
            &mut stream,
            tsig,
            &mut prior,
            &mut continued,
            gss_key.as_deref(),
        )?;
        if let Some(h) = progress {
            h.add_blocked_io(t0.elapsed());
            h.add_progress(0, 0, 1, None);
        }
        ensure!(
            p.flags & 0x0f == RCODE_NOERROR as u16,
            "AXFR rcode {}",
            p.flags & 0x0f
        );
        let mut closed = false;
        for rr in p.answers {
            if rr.rtype == tsig::T_TSIG {
                continue;
            }
            let is_soa = rr.rtype == types::T_SOA;
            let wire = rr.to_wire_rr();
            if let Some(h) = progress {
                h.add_progress(
                    1,
                    wire.rdata.len() as u64 + wire.owner.len() as u64,
                    0,
                    Some(&wire.owner),
                );
            }
            on_rr(wire)?;
            n = n.saturating_add(1);
            if is_soa {
                if saw_first_soa {
                    closed = true;
                    break;
                }
                saw_first_soa = true;
            }
        }
        if closed {
            if tsig.is_some() {
                ensure!(signed, "final AXFR response missing TSIG");
            }
            return Ok(n);
        }
        if n > max_records {
            bail!("AXFR too large");
        }
    }
}

pub fn axfr_pull_opts(
    addr: &str,
    zone: &str,
    tsig: Option<&TsigKey>,
    opts: &ConnectOpts,
) -> Result<Vec<WireRr>> {
    let mut out = Vec::new();
    axfr_pull_each_in_memory(addr, zone, tsig, opts, |rr| {
        out.push(rr);
        Ok(())
    })?;
    Ok(out)
}

/// Stream a full AXFR onto disk. One DNS message is held in RAM at a time.
pub fn axfr_pull_spool_opts(
    addr: &str,
    zone: &str,
    tsig: Option<&TsigKey>,
    opts: &ConnectOpts,
    spool_dir: Option<&std::path::Path>,
) -> Result<crate::inline::xfr_spool::AxfrSpool> {
    axfr_pull_spool_progress(addr, zone, tsig, opts, spool_dir, None)
}

pub fn axfr_pull_spool_progress(
    addr: &str,
    zone: &str,
    tsig: Option<&TsigKey>,
    opts: &ConnectOpts,
    spool_dir: Option<&std::path::Path>,
    progress: Option<&crate::inline::xfr_session::XfrHandle>,
) -> Result<crate::inline::xfr_spool::AxfrSpool> {
    let mut spool = crate::inline::xfr_spool::AxfrSpoolWriter::create(spool_dir)?;
    axfr_pull_each_progress(
        addr,
        zone,
        tsig,
        opts,
        progress,
        crate::tune::xfr_spool_record_cap(),
        &mut |rr| spool.push(&rr),
    )?;
    spool.finish()
}

/// Result of an IXFR attempt.
pub enum IxfrResult {
    /// Peer fell back to AXFR (or sent AXFR-style).
    Axfr(Vec<WireRr>),
    /// Incremental: already up to date (single SOA).
    UpToDate,
    /// Incremental diffs as unsigned RR changes (SOA excluded; caller bumps).
    Diffs(Vec<crate::inline::apply::UnsignedDelta>),
}

/// Pull IXFR from `client_serial`. Falls back to interpreting AXFR-shaped answers.
pub fn ixfr_pull(
    addr: &str,
    zone: &str,
    client_serial: u32,
    current_soa_rdata: &[u8],
    tsig: Option<&TsigKey>,
) -> Result<IxfrResult> {
    ixfr_pull_opts(
        addr,
        zone,
        client_serial,
        current_soa_rdata,
        tsig,
        &ConnectOpts::default(),
    )
}

pub fn ixfr_pull_opts(
    addr: &str,
    zone: &str,
    client_serial: u32,
    current_soa_rdata: &[u8],
    tsig: Option<&TsigKey>,
    opts: &ConnectOpts,
) -> Result<IxfrResult> {
    use crate::inline::apply::UnsignedDelta;
    use crate::inline::dnsmsg::QTYPE_IXFR;

    let mut stream = connect(addr, opts)?;
    let gss_key = negotiate_gss(addr, opts)?;
    // Build IXFR query with authority SOA carrying client_serial.
    let q = Question {
        name: zone.to_string(),
        qtype: QTYPE_IXFR,
        qclass: CLASS_IN,
    };
    let soa = WireRr {
        owner: zone.to_string(),
        rtype: types::T_SOA,
        ttl: 3600,
        rdata: patch_soa_serial(current_soa_rdata, client_serial)?,
    };
    let mut msg =
        crate::inline::dnsmsg::build_response(3, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[])?;
    msg[2] &= !0x80;
    // Insert authority SOA: bump nscount and append RR
    msg[8..10].copy_from_slice(&1u16.to_be_bytes());
    msg.extend(crate::inline::dnsmsg::encode_rr(&soa)?);
    decorate_xfr_query(&mut msg, opts.tls, tsig)?;

    let (wire, mut prior) = sign_outbound(msg, tsig, opts.sig0.as_ref(), gss_key.as_deref())?;
    write_msg(&mut stream, &wire)?;

    let mut all = Vec::new();
    let mut continued = false;
    loop {
        let p = read_answer(
            &mut stream,
            tsig,
            &mut prior,
            &mut continued,
            gss_key.as_deref(),
        )?;
        ensure!(
            p.flags & 0x0f == RCODE_NOERROR as u16,
            "IXFR rcode {}",
            p.flags & 0x0f
        );
        for rr in &p.answers {
            if rr.rtype != tsig::T_TSIG {
                all.push(rr.to_wire_rr());
            }
        }
        // Done when we have seen closing SOA for IXFR/AXFR
        let soa_count = all.iter().filter(|r| r.rtype == types::T_SOA).count();
        if soa_count >= 2 {
            // Heuristic finish: if last is SOA and we have content
            if all.last().map(|r| r.rtype) == Some(types::T_SOA) {
                break;
            }
        }
        if all.len() == 1 && all[0].rtype == types::T_SOA {
            return Ok(IxfrResult::UpToDate);
        }
        if all.len() > max_in_memory_xfr_records() {
            bail!("IXFR too large");
        }
        // Single-message responses are common
        if p.answers.is_empty() {
            break;
        }
        // If TCP connection might send more; try one more read with short timeout — for
        // simplicity break after first message if it already ends with SOA after ≥2 SOAs.
        if soa_count >= 2 && all.last().map(|r| r.rtype) == Some(types::T_SOA) {
            break;
        }
    }

    // AXFR shape: SOA, non-SOA..., SOA  and no intermediate SOA pairs as IXFR
    let soa_idxs: Vec<_> = all
        .iter()
        .enumerate()
        .filter(|(_, r)| r.rtype == types::T_SOA)
        .map(|(i, _)| i)
        .collect();
    if soa_idxs.len() == 2 && soa_idxs[0] == 0 && soa_idxs[1] == all.len() - 1 {
        return Ok(IxfrResult::Axfr(all));
    }
    if soa_idxs.len() == 1 {
        return Ok(IxfrResult::UpToDate);
    }

    // IXFR: SOA(new), then (SOA(old), deletes..., SOA(new), adds...)* , SOA(new)
    let mut deltas = Vec::new();
    let mut i = 1; // skip leading new SOA
    while i < all.len() {
        if all[i].rtype != types::T_SOA {
            // Unexpected — treat as AXFR
            return Ok(IxfrResult::Axfr(all));
        }
        i += 1; // old SOA
                // deletes until next SOA
        while i < all.len() && all[i].rtype != types::T_SOA {
            if !types::is_stripped_inbound(all[i].rtype)
                && !types::is_apex_dnssec_material(all[i].rtype)
            {
                deltas.push(UnsignedDelta::delete_rr(
                    all[i].owner.clone(),
                    all[i].rtype,
                    all[i].rdata.clone(),
                ));
            }
            i += 1;
        }
        if i >= all.len() {
            break;
        }
        // new SOA for this increment
        i += 1;
        while i < all.len() && all[i].rtype != types::T_SOA {
            if !types::is_stripped_inbound(all[i].rtype)
                && !types::is_apex_dnssec_material(all[i].rtype)
            {
                deltas.push(UnsignedDelta::add(
                    all[i].owner.clone(),
                    all[i].rtype,
                    all[i].ttl,
                    all[i].rdata.clone(),
                ));
            }
            i += 1;
        }
        // If this was the final SOA, stop
        if i == all.len() - 1 && all[i].rtype == types::T_SOA {
            break;
        }
    }
    Ok(IxfrResult::Diffs(deltas))
}

/// Daemon IXFR/AXFR pull: incremental diffs stay in RAM; AXFR-shaped replies spool.
pub enum IxfrSpoolResult {
    UpToDate,
    Diffs {
        deltas: Vec<crate::inline::apply::UnsignedDelta>,
        /// True when the IXFR payload included a ZONEMD RR (stripped from `deltas`).
        saw_zonemd: bool,
    },
    Axfr(crate::inline::xfr_spool::AxfrSpool),
}

pub fn ixfr_pull_spool_opts(
    addr: &str,
    zone: &str,
    client_serial: u32,
    current_soa_rdata: &[u8],
    tsig: Option<&TsigKey>,
    opts: &ConnectOpts,
    spool_dir: Option<&std::path::Path>,
) -> Result<IxfrSpoolResult> {
    ixfr_pull_spool_progress(
        addr,
        zone,
        client_serial,
        current_soa_rdata,
        tsig,
        opts,
        spool_dir,
        None,
    )
}

pub fn ixfr_pull_spool_progress(
    addr: &str,
    zone: &str,
    client_serial: u32,
    current_soa_rdata: &[u8],
    tsig: Option<&TsigKey>,
    opts: &ConnectOpts,
    spool_dir: Option<&std::path::Path>,
    progress: Option<&crate::inline::xfr_session::XfrHandle>,
) -> Result<IxfrSpoolResult> {
    use crate::inline::apply::UnsignedDelta;
    use crate::inline::dnsmsg::QTYPE_IXFR;
    use crate::inline::xfr_spool::{for_each_spool_rr, load_spool, AxfrSpoolWriter};

    let mut stream = connect(addr, opts)?;
    let gss_key = negotiate_gss(addr, opts)?;
    if let Some(h) = progress {
        if let Some(p) = stream.path_probe() {
            h.set_path(p);
        }
        h.set_transport(stream.transport());
        h.set_phase(crate::inline::xfr_session::XfrPhase::Fetching);
    }
    let q = Question {
        name: zone.to_string(),
        qtype: QTYPE_IXFR,
        qclass: CLASS_IN,
    };
    let soa = WireRr {
        owner: zone.to_string(),
        rtype: types::T_SOA,
        ttl: 3600,
        rdata: patch_soa_serial(current_soa_rdata, client_serial)?,
    };
    let mut msg =
        crate::inline::dnsmsg::build_response(3, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[])?;
    msg[2] &= !0x80;
    msg[8..10].copy_from_slice(&1u16.to_be_bytes());
    msg.extend(crate::inline::dnsmsg::encode_rr(&soa)?);
    decorate_xfr_query(&mut msg, opts.tls, tsig)?;

    let (wire, mut prior) = sign_outbound(msg, tsig, opts.sig0.as_ref(), gss_key.as_deref())?;
    write_msg(&mut stream, &wire)?;

    let mut spool = AxfrSpoolWriter::create(spool_dir)?;
    let mut continued = false;
    let mut n = 0usize;
    let mut soa_count = 0usize;
    let mut last_soa = false;
    loop {
        let t0 = std::time::Instant::now();
        let p = read_answer(
            &mut stream,
            tsig,
            &mut prior,
            &mut continued,
            gss_key.as_deref(),
        )?;
        if let Some(h) = progress {
            h.add_blocked_io(t0.elapsed());
            h.add_progress(0, 0, 1, None);
        }
        ensure!(
            p.flags & 0x0f == RCODE_NOERROR as u16,
            "IXFR rcode {}",
            p.flags & 0x0f
        );
        for rr in &p.answers {
            if rr.rtype == tsig::T_TSIG {
                continue;
            }
            last_soa = rr.rtype == types::T_SOA;
            if last_soa {
                soa_count += 1;
            }
            let wire = rr.to_wire_rr();
            if let Some(h) = progress {
                h.add_progress(
                    1,
                    wire.rdata.len() as u64 + wire.owner.len() as u64,
                    0,
                    Some(&wire.owner),
                );
            }
            spool.push(&wire)?;
            n = n.saturating_add(1);
        }
        if soa_count >= 2 && last_soa {
            break;
        }
        if n == 1 && last_soa {
            return Ok(IxfrSpoolResult::UpToDate);
        }
        if n > crate::tune::xfr_spool_record_cap() {
            bail!("IXFR too large");
        }
        if p.answers.is_empty() {
            break;
        }
    }
    let spool = spool.finish()?;
    if n == 1 {
        return Ok(IxfrSpoolResult::UpToDate);
    }

    let mut first_soa = false;
    let mut last_is_soa = false;
    let mut soas = 0usize;
    let mut count = 0usize;
    for_each_spool_rr(spool.path(), |rr| {
        if count == 0 {
            first_soa = rr.rtype == types::T_SOA;
        }
        last_is_soa = rr.rtype == types::T_SOA;
        if last_is_soa {
            soas += 1;
        }
        count += 1;
        Ok(())
    })?;
    if soas == 1 {
        return Ok(IxfrSpoolResult::UpToDate);
    }
    if soas == 2 && first_soa && last_is_soa {
        return Ok(IxfrSpoolResult::Axfr(spool));
    }

    let all = load_spool(spool.path())?;
    let saw_zonemd = all.iter().any(|r| r.rtype == types::T_ZONEMD);
    let mut deltas = Vec::new();
    let mut i = 1;
    while i < all.len() {
        if all[i].rtype != types::T_SOA {
            return Ok(IxfrSpoolResult::Axfr(spool));
        }
        i += 1;
        while i < all.len() && all[i].rtype != types::T_SOA {
            if !types::is_stripped_inbound(all[i].rtype)
                && !types::is_apex_dnssec_material(all[i].rtype)
            {
                deltas.push(UnsignedDelta::delete_rr(
                    all[i].owner.clone(),
                    all[i].rtype,
                    all[i].rdata.clone(),
                ));
            }
            i += 1;
        }
        if i >= all.len() {
            break;
        }
        i += 1;
        while i < all.len() && all[i].rtype != types::T_SOA {
            if !types::is_stripped_inbound(all[i].rtype)
                && !types::is_apex_dnssec_material(all[i].rtype)
            {
                deltas.push(UnsignedDelta::add(
                    all[i].owner.clone(),
                    all[i].rtype,
                    all[i].ttl,
                    all[i].rdata.clone(),
                ));
            }
            i += 1;
        }
        if i == all.len() - 1 && all[i].rtype == types::T_SOA {
            break;
        }
    }
    Ok(IxfrSpoolResult::Diffs { deltas, saw_zonemd })
}

pub fn soa_serial_from_rdata(rdata: &[u8]) -> Result<u32> {
    let mut i = 0;
    for _ in 0..2 {
        while i < rdata.len() {
            let len = rdata[i] as usize;
            i += 1;
            if len == 0 {
                break;
            }
            i += len;
        }
    }
    ensure!(i + 4 <= rdata.len(), "short SOA");
    Ok(u32::from_be_bytes(
        rdata[i..i + 4].try_into().expect("SOA serial is 4 bytes"),
    ))
}

pub fn patch_soa_serial(rdata: &[u8], serial: u32) -> Result<Vec<u8>> {
    let mut out = rdata.to_vec();
    let mut i = 0;
    for _ in 0..2 {
        while i < out.len() {
            let len = out[i] as usize;
            i += 1;
            if len == 0 {
                break;
            }
            i += len;
        }
    }
    ensure!(i + 4 <= out.len(), "short SOA");
    out[i..i + 4].copy_from_slice(&serial.to_be_bytes());
    Ok(out)
}
