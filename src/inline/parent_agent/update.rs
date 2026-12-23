//! RFC 2136 UPDATE builders for parent DS / NS / glue.

use super::ds::DsSpec;
use crate::inline::dnsmsg::{parse_message, CLASS_IN, OPCODE_UPDATE, QTYPE_SOA, RCODE_NOERROR};
use crate::inline::tsig::{self, TsigKey};
use crate::name::wire::to_wire_name;
use crate::rr::types::T_DS;
use anyhow::{bail, ensure, Context, Result};
use std::net::SocketAddr;
use std::time::Duration;

/// RFC 2136 §2.5.4: "delete an RR from an RRset" uses CLASS NONE.
pub const CLASS_NONE: u16 = 254;
/// RFC 2136 §2.5.2: "delete an RRset" uses CLASS ANY.
pub const CLASS_ANY: u16 = 255;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DsUpdateOp {
    /// Add this DS (CLASS IN).
    Add(DsSpec),
    /// Delete exactly this DS RDATA (CLASS NONE, TTL 0).
    DeleteSpecific(DsSpec),
    /// Delete the whole DS RRset at the child name (CLASS ANY). Used only for `go_insecure`.
    DeleteAll,
}

/// DS ops as generic UPDATE RRs at `child`.
pub fn ds_ops_to_rr(child: &str, ops: &[DsUpdateOp], ttl: u32) -> Vec<RrUpdateOp> {
    ops.iter()
        .map(|op| match op {
            DsUpdateOp::Add(ds) => RrUpdateOp::add(child, T_DS, ttl, ds.rdata()),
            DsUpdateOp::DeleteSpecific(ds) => RrUpdateOp {
                owner: child.to_string(),
                rtype: T_DS,
                class: CLASS_NONE,
                ttl: 0,
                rdata: ds.rdata(),
            },
            DsUpdateOp::DeleteAll => RrUpdateOp::delete_rrset(child, T_DS),
        })
        .collect()
}

/// Build an UPDATE message for `parent_zone` touching DS at `child`.
pub fn build_ds_update(
    id: u16,
    parent_zone: &str,
    child: &str,
    ops: &[DsUpdateOp],
    ttl: u32,
) -> Result<Vec<u8>> {
    ensure!(!ops.is_empty(), "no DS update operations");
    build_update(id, parent_zone, &[], &ds_ops_to_rr(child, ops, ttl))
}

/// RFC 2136 §2.4 prerequisite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prereq {
    /// §2.4.2 "RRset exists (value dependent)": the RRset is exactly `rdatas`.
    RrsetExact {
        owner: String,
        rtype: u16,
        rdatas: Vec<Vec<u8>>,
    },
    /// §2.4.3 "RRset does not exist".
    RrsetAbsent { owner: String, rtype: u16 },
}

impl Prereq {
    /// The RRset must be `rdatas` (empty = must not exist).
    pub fn rrset_is(owner: &str, rtype: u16, rdatas: Vec<Vec<u8>>) -> Self {
        if rdatas.is_empty() {
            Self::RrsetAbsent {
                owner: owner.to_string(),
                rtype,
            }
        } else {
            Self::RrsetExact {
                owner: owner.to_string(),
                rtype,
                rdatas,
            }
        }
    }

    fn encode(&self, msg: &mut Vec<u8>) -> Result<u16> {
        match self {
            Self::RrsetExact {
                owner,
                rtype,
                rdatas,
            } => {
                let o = to_wire_name(owner)?;
                for rd in rdatas {
                    msg.extend_from_slice(&o);
                    msg.extend_from_slice(&rtype.to_be_bytes());
                    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
                    msg.extend_from_slice(&0u32.to_be_bytes());
                    msg.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                    msg.extend_from_slice(rd);
                }
                Ok(rdatas.len() as u16)
            }
            Self::RrsetAbsent { owner, rtype } => {
                msg.extend(to_wire_name(owner)?);
                msg.extend_from_slice(&rtype.to_be_bytes());
                msg.extend_from_slice(&CLASS_NONE.to_be_bytes());
                msg.extend_from_slice(&0u32.to_be_bytes());
                msg.extend_from_slice(&0u16.to_be_bytes());
                Ok(1)
            }
        }
    }
}

/// Build an UPDATE with prerequisites and update RRs.
pub fn build_update(
    id: u16,
    parent_zone: &str,
    prereqs: &[Prereq],
    ops: &[RrUpdateOp],
) -> Result<Vec<u8>> {
    ensure!(!ops.is_empty(), "no UPDATE operations");
    let mut pre = Vec::new();
    let mut prcount = 0u16;
    for p in prereqs {
        prcount += p.encode(&mut pre)?;
    }
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&((u16::from(OPCODE_UPDATE) & 0x0f) << 11).to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // ZOCOUNT
    msg.extend_from_slice(&prcount.to_be_bytes()); // PRCOUNT
    msg.extend_from_slice(&(ops.len() as u16).to_be_bytes()); // UPCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // ADCOUNT
    msg.extend(to_wire_name(parent_zone)?);
    msg.extend_from_slice(&QTYPE_SOA.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    msg.extend(pre);
    for op in ops {
        msg.extend(to_wire_name(&op.owner)?);
        msg.extend_from_slice(&op.rtype.to_be_bytes());
        msg.extend_from_slice(&op.class.to_be_bytes());
        msg.extend_from_slice(&op.ttl.to_be_bytes());
        msg.extend_from_slice(&(op.rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&op.rdata);
    }
    Ok(msg)
}

/// The parent refused an UPDATE because a prerequisite no longer holds
/// (RFC 2136 YXRRSET / NXRRSET): its data changed since we last looked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrereqFailed {
    pub rcode: u8,
    pub server: String,
}

impl std::fmt::Display for PrereqFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "parent UPDATE prerequisite failed (rcode {}) at {}",
            self.rcode, self.server
        )
    }
}

impl std::error::Error for PrereqFailed {}

use crate::inline::dnsmsg::{RCODE_NXRRSET, RCODE_YXRRSET};

/// One UPDATE section RR (owner / type / class / ttl / rdata).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrUpdateOp {
    pub owner: String,
    pub rtype: u16,
    /// CLASS IN = add; CLASS NONE = delete specific; CLASS ANY = delete RRset.
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl RrUpdateOp {
    pub fn add(owner: impl Into<String>, rtype: u16, ttl: u32, rdata: Vec<u8>) -> Self {
        Self {
            owner: owner.into(),
            rtype,
            class: CLASS_IN,
            ttl,
            rdata,
        }
    }

    pub fn delete_rrset(owner: impl Into<String>, rtype: u16) -> Self {
        Self {
            owner: owner.into(),
            rtype,
            class: CLASS_ANY,
            ttl: 0,
            rdata: Vec::new(),
        }
    }
}

/// Build an UPDATE with arbitrary RRset ops (NS / glue / etc.).
pub fn build_rr_update(id: u16, parent_zone: &str, ops: &[RrUpdateOp]) -> Result<Vec<u8>> {
    build_update(id, parent_zone, &[], ops)
}

/// Send an UPDATE over TCP (optionally TSIG- or SIG(0)-signed) and require NOERROR.
///
/// `parent` may expand to several addresses (one primary, several
/// interfaces); they are tried in order and the first answer wins.
pub fn send_update(
    parent: &str,
    msg: Vec<u8>,
    tsig_key: Option<&TsigKey>,
    timeout: Duration,
) -> Result<()> {
    send_update_signed(parent, msg, tsig_key, None, timeout)
}

/// Like [`send_update`], with an optional SIG(0) key (RFC 2931).
pub fn send_update_signed(
    parent: &str,
    msg: Vec<u8>,
    tsig_key: Option<&TsigKey>,
    sig0: Option<&crate::inline::sig0::Sig0Key>,
    timeout: Duration,
) -> Result<()> {
    let addrs = crate::inline::dns_target::resolve_target(
        parent,
        crate::inline::dns_target::DEFAULT_DNS_PORT,
    )
    .with_context(|| format!("resolve parent {parent}"))?;
    send_update_to_signed(&addrs, msg, tsig_key, sig0, timeout)
}

/// Like [`send_update`] for already-resolved primary addresses.
///
/// A YXRRSET / NXRRSET answer is returned as a [`PrereqFailed`] error
/// without trying further addresses.
pub fn send_update_to(
    addrs: &[SocketAddr],
    msg: Vec<u8>,
    tsig_key: Option<&TsigKey>,
    timeout: Duration,
) -> Result<()> {
    send_update_to_signed(addrs, msg, tsig_key, None, timeout)
}

/// Like [`send_update_to`], with an optional SIG(0) key (RFC 2931).
pub fn send_update_to_signed(
    addrs: &[SocketAddr],
    msg: Vec<u8>,
    tsig_key: Option<&TsigKey>,
    sig0: Option<&crate::inline::sig0::Sig0Key>,
    timeout: Duration,
) -> Result<()> {
    ensure!(!addrs.is_empty(), "no address for the parent primary");
    if tsig_key.is_some() && sig0.is_some() {
        bail!("TSIG and SIG(0) cannot both sign the same UPDATE");
    }
    let gss = crate::inline::gss_tsig::daemon_state();
    let use_gss = gss.enabled();
    if use_gss && (tsig_key.is_some() || sig0.is_some()) {
        bail!("GSS-TSIG cannot be combined with TSIG or SIG(0) on the same UPDATE");
    }
    let (wire, mac) = if use_gss {
        (msg.clone(), Vec::new())
    } else {
        match (tsig_key, sig0) {
            (Some(k), _) => tsig::sign_request(msg, k)?,
            (None, Some(k)) => (crate::inline::sig0::sign_request(msg, k)?, Vec::new()),
            (None, None) => (msg, Vec::new()),
        }
    };
    let mut last = None;
    for &addr in addrs {
        let (wire, mac) = if use_gss {
            let key = crate::inline::gss_tsig::negotiate_client(&gss, &addr.to_string(), timeout)?;
            crate::inline::gss_tsig::sign_request(&gss, wire.clone(), &key)?
        } else {
            (wire.clone(), mac.clone())
        };
        let resp = match crate::inline::parent_agent::wire::tcp_exchange_addr(addr, &wire, timeout)
        {
            Ok(r) => r,
            Err(e) => {
                last = Some(e);
                continue;
            }
        };
        let resp = if use_gss {
            let (stripped, outcome, _) = crate::inline::gss_tsig::verify_inbound(&gss, &resp)?;
            match outcome {
                crate::inline::tsig::VerifyOutcome::Signed(_) => stripped,
                crate::inline::tsig::VerifyOutcome::Failed(f) => {
                    bail!("GSS-TSIG UPDATE response failed: {f:?}");
                }
                crate::inline::tsig::VerifyOutcome::Unsigned => resp,
            }
        } else {
            match tsig_key {
                Some(k) => tsig::verify_response(&resp, k, &mac, false)?.0,
                None => resp,
            }
        };
        let p = parse_message(&resp)?;
        let rcode = (p.flags & 0x0f) as u8;
        if rcode == RCODE_YXRRSET || rcode == RCODE_NXRRSET {
            return Err(PrereqFailed {
                rcode,
                server: addr.to_string(),
            }
            .into());
        }
        if rcode != RCODE_NOERROR {
            bail!("parent UPDATE rcode {rcode} from {addr}");
        }
        return Ok(());
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("parent UPDATE: no address answered")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_wire_layout() {
        let ds = DsSpec {
            key_tag: 1,
            algorithm: 13,
            digest_type: 2,
            digest: vec![0xaa; 32],
        };
        let msg = build_ds_update(
            7,
            "com.",
            "example.com.",
            &[
                DsUpdateOp::Add(ds.clone()),
                DsUpdateOp::DeleteSpecific(ds.clone()),
            ],
            3600,
        )
        .unwrap();
        let p = parse_message(&msg).unwrap();
        assert_eq!(p.opcode, OPCODE_UPDATE);
        assert_eq!(p.questions[0].name, "com.");
        assert_eq!(p.authority.len(), 2);
        assert_eq!(p.authority[0].class, CLASS_IN);
        assert_eq!(p.authority[0].ttl, 3600);
        assert_eq!(p.authority[1].class, CLASS_NONE);
        assert_eq!(p.authority[1].ttl, 0);
        assert_eq!(p.authority[1].rdata, ds.rdata());
        assert_eq!(p.authority[1].owner, "example.com.");
    }

    #[test]
    fn prereq_wire_layout() {
        let ds = DsSpec {
            key_tag: 1,
            algorithm: 13,
            digest_type: 2,
            digest: vec![0xaa; 32],
        };
        let ops = ds_ops_to_rr("example.com.", &[DsUpdateOp::Add(ds.clone())], 300);
        let pre = [
            Prereq::rrset_is("example.com.", T_DS, vec![ds.rdata()]),
            Prereq::rrset_is("example.com.", crate::rr::types::T_NS, vec![]),
        ];
        let msg = build_update(9, "com.", &pre, &ops).unwrap();
        let p = parse_message(&msg).unwrap();
        // Prerequisites travel in the answer section.
        assert_eq!(p.answers.len(), 2);
        assert_eq!(p.answers[0].class, CLASS_IN);
        assert_eq!(p.answers[0].ttl, 0);
        assert_eq!(p.answers[0].rdata, ds.rdata());
        assert_eq!(p.answers[1].class, CLASS_NONE);
        assert!(p.answers[1].rdata.is_empty());
        assert_eq!(p.authority.len(), 1);
    }
}
