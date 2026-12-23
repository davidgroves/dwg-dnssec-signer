//! RFC 9615 authenticated DNSSEC bootstrapping.
//!
//! An insecure child proves its CDS / CDNSKEY by publishing copies at
//! `_dsboot.<child>._signal.<ns>` for every nameserver `<ns>`, in zones that
//! are themselves DNSSEC-secure. The parental agent asks a validating resolver
//! for those copies, requires the AD bit, and requires each copy to equal the
//! in-zone RRset. Nameservers inside the child zone cannot carry signals.

use super::child::{in_bailiwick, normalize};
use super::wire::{is_authenticated_data, query, rcode, QueryOpts};
use crate::inline::dnsmsg::{ParsedMessage, RCODE_NOERROR, RCODE_NXDOMAIN};
use crate::rr::types::{T_CDNSKEY, T_CDS};
use anyhow::{bail, ensure, Context, Result};
use std::time::Duration;

/// `_dsboot.<child>._signal.<ns>` (RFC 9615 §2).
pub fn signal_name(child: &str, ns: &str) -> String {
    let child = normalize(child);
    let ns = normalize(ns);
    format!("_dsboot.{}._signal.{ns}", child.trim_end_matches('.'))
}

/// Check one resolver answer against the in-zone RRset.
pub fn check_signal_answer(
    p: &ParsedMessage,
    qname: &str,
    qtype: u16,
    expected: &[Vec<u8>],
) -> Result<()> {
    let rc = rcode(p);
    ensure!(
        rc == RCODE_NOERROR || (rc == RCODE_NXDOMAIN && expected.is_empty()),
        "{qname} type {qtype}: rcode {rc}"
    );
    ensure!(
        is_authenticated_data(p),
        "{qname} type {qtype}: resolver did not authenticate the answer (no AD bit)"
    );
    let qname = normalize(qname);
    let mut got: Vec<Vec<u8>> = p
        .answers
        .iter()
        .filter(|rr| rr.rtype == qtype && normalize(&rr.owner) == qname)
        .map(|rr| rr.rdata.clone())
        .collect();
    got.sort();
    got.dedup();
    let mut want = expected.to_vec();
    want.sort();
    want.dedup();
    ensure!(
        got == want,
        "{qname} type {qtype}: signal does not match the in-zone RRset"
    );
    Ok(())
}

/// Verify RFC 9615 signals for `child` at every name in `ns_names`.
pub fn authenticate(
    child: &str,
    ns_names: &[String],
    cds: &[Vec<u8>],
    cdnskey: &[Vec<u8>],
    resolvers: &[String],
    timeout: Duration,
) -> Result<()> {
    ensure!(!resolvers.is_empty(), "no bootstrap resolvers configured");
    ensure!(!ns_names.is_empty(), "{child}: no nameservers to check");
    for ns in ns_names {
        if in_bailiwick(ns, child) {
            bail!("{child}: nameserver {ns} is inside the child zone and cannot carry an RFC 9615 signal");
        }
    }
    let opts = QueryOpts {
        dnssec_ok: true,
        recursion: true,
        timeout,
        tsig: None,
    };
    for ns in ns_names {
        let qname = signal_name(child, ns);
        for (t, expected) in [(T_CDS, cds), (T_CDNSKEY, cdnskey)] {
            let mut last = None;
            let mut ok = false;
            for r in resolvers {
                match query(r, &qname, t, opts)
                    .with_context(|| format!("resolver {r}"))
                    .and_then(|p| check_signal_answer(&p, &qname, t, expected))
                {
                    Ok(()) => {
                        ok = true;
                        break;
                    }
                    Err(e) => last = Some(e),
                }
            }
            if !ok {
                return Err(
                    last.unwrap_or_else(|| anyhow::anyhow!("{qname}: no resolver answered"))
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::dnsmsg::{build_response, parse_message, Question, CLASS_IN, OPCODE_QUERY};
    use crate::inline::view::WireRr;

    fn answer(qname: &str, rdatas: &[Vec<u8>], ad: bool) -> ParsedMessage {
        let q = Question {
            name: qname.into(),
            qtype: T_CDS,
            qclass: CLASS_IN,
        };
        let rrs: Vec<WireRr> = rdatas
            .iter()
            .map(|rd| WireRr {
                owner: qname.into(),
                rtype: T_CDS,
                ttl: 300,
                rdata: rd.clone(),
            })
            .collect();
        let mut wire = build_response(1, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &rrs).unwrap();
        if ad {
            wire[3] |= 0x20;
        }
        parse_message(&wire).unwrap()
    }

    #[test]
    fn signal_owner_layout() {
        assert_eq!(
            signal_name("Example.co.uk", "ns1.provider.net"),
            "_dsboot.example.co.uk._signal.ns1.provider.net."
        );
    }

    #[test]
    fn answer_must_be_authenticated_and_equal() {
        let q = signal_name("child.test.", "ns1.provider.net.");
        let rd = vec![vec![0, 1, 13, 2, 0xaa]];
        assert!(check_signal_answer(&answer(&q, &rd, true), &q, T_CDS, &rd).is_ok());
        let e = check_signal_answer(&answer(&q, &rd, false), &q, T_CDS, &rd).unwrap_err();
        assert!(e.to_string().contains("AD"), "{e}");
        let other = vec![vec![0, 2, 13, 2, 0xbb]];
        assert!(check_signal_answer(&answer(&q, &other, true), &q, T_CDS, &rd).is_err());
    }

    #[test]
    fn in_bailiwick_nameservers_refused() {
        let e = authenticate(
            "child.test.",
            &["ns1.child.test.".into()],
            &[],
            &[],
            &["127.0.0.1:1".into()],
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert!(e.to_string().contains("inside the child zone"), "{e}");
    }
}
