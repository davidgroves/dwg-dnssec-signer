//! Presentation-format RR rendering.

use crate::rr::types::{self, RrType};
use anyhow::{bail, Context, Result};
use domain::base::iana::Rtype;
use domain::base::name::ParsedName;
use domain::base::rdata::ParseRecordData;
use domain::base::zonefile_fmt::{DisplayKind, ZonefileFmt};
use domain::dep::octseq::parse::Parser;
use domain::rdata::ZoneRecordData;

type ParsedRdata<'a> = ZoneRecordData<&'a [u8], ParsedName<&'a [u8]>>;

pub fn write_presentation_rr(owner: &str, ttl: u32, rtype: RrType, rdata: &[u8]) -> Result<String> {
    let rdata_txt = rdata_to_text(rtype, rdata)?;
    Ok(format!(
        "{owner} {ttl} IN {} {rdata_txt}",
        types::rr_type_to_str(rtype)
    ))
}

fn rdata_to_text(rtype: RrType, rdata: &[u8]) -> Result<String> {
    match rtype {
        types::T_RRSIG => {
            // Full owner/TTL/IN/RRSIG line is built via rrsig_to_presentation.
            bail!("RRSIG presentation requires rrsig_to_presentation")
        }
        types::T_DELEG | types::T_DELEGPARAM => crate::rr::deleg::to_presentation(rdata),
        types::T_CSYNC => csync_to_text(rdata),
        types::T_DSYNC => dsync_to_text(rdata),
        _ => domain_rdata_to_text(rtype, rdata),
    }
}

fn domain_rdata_to_text(rtype: RrType, rdata: &[u8]) -> Result<String> {
    let mut parser = Parser::from_ref(rdata);
    let parsed = ParsedRdata::parse_rdata(Rtype::from_int(rtype), &mut parser)
        .with_context(|| format!("parse {} RDATA", types::rr_type_to_str(rtype)))?
        .with_context(|| format!("missing {} RDATA parser", types::rr_type_to_str(rtype)))?;
    if parser.remaining() != 0 {
        bail!("trailing bytes in {} RDATA", types::rr_type_to_str(rtype));
    }
    match parsed {
        ZoneRecordData::Unknown(_) => Ok(rfc3597(rdata)),
        known => Ok(known.display_zonefile(DisplayKind::Simple).to_string()),
    }
}

fn rfc3597(rdata: &[u8]) -> String {
    format!("\\# {} {}", rdata.len(), hex::encode_upper(rdata))
}

fn csync_to_text(rdata: &[u8]) -> Result<String> {
    let (serial, flags, types) = crate::inline::csync::decode_csync_rdata(rdata)?;
    let names: Vec<String> = types
        .iter()
        .map(|&t| crate::rr::types::rr_type_to_str(t))
        .collect();
    Ok(format!("{serial} {flags} {}", names.join(" ")))
}

fn dsync_to_text(rdata: &[u8]) -> Result<String> {
    let parsed = crate::inline::dsync::DsyncRdata::decode(rdata)?;
    Ok(crate::inline::dsync::format_presentation(&parsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::wire::to_wire_name;

    fn name(n: &str) -> Vec<u8> {
        to_wire_name(n).unwrap()
    }

    #[test]
    fn ns_and_a_presentation() {
        let ns = write_presentation_rr(
            "example.com.",
            172800,
            types::T_NS,
            &name("a.gtld-servers.net."),
        )
        .unwrap();
        assert_eq!(ns, "example.com. 172800 IN NS a.gtld-servers.net.");
        let a =
            write_presentation_rr("ns1.example.com.", 300, types::T_A, &[192, 0, 2, 1]).unwrap();
        assert_eq!(a, "ns1.example.com. 300 IN A 192.0.2.1");
    }

    #[test]
    fn ds_hex_is_uppercase() {
        let mut rd = Vec::new();
        rd.extend_from_slice(&12345u16.to_be_bytes());
        rd.push(13);
        rd.push(2);
        rd.extend_from_slice(&[0xab; 4]);
        let line = write_presentation_rr("example.com.", 86400, types::T_DS, &rd).unwrap();
        assert_eq!(line, "example.com. 86400 IN DS 12345 13 2 ABABABAB");
    }

    #[test]
    fn caa_and_tlsa_are_native() {
        let mut caa = vec![0, 5];
        caa.extend_from_slice(b"issue");
        caa.extend_from_slice(b"letsencrypt.org");
        let line = write_presentation_rr("example.com.", 300, types::T_CAA, &caa).unwrap();
        assert_eq!(line, "example.com. 300 IN CAA 0 issue \"letsencrypt.org\"");

        let mut tlsa = vec![3, 1, 1];
        tlsa.extend_from_slice(&[0xcd; 4]);
        let line = write_presentation_rr("example.com.", 300, types::T_TLSA, &tlsa).unwrap();
        assert_eq!(line, "example.com. 300 IN TLSA 3 1 1 CDCDCDCD");
    }

    #[test]
    fn csync_and_dsync_are_native() {
        let desire = crate::inline::csync::CsyncDesire {
            flags: 1,
            types: vec![types::T_NS, types::T_A],
            ttl: 3600,
        };
        let rd = desire.to_rdata(42).unwrap();
        let line = write_presentation_rr("example.com.", 3600, types::T_CSYNC, &rd).unwrap();
        assert_eq!(line, "example.com. 3600 IN CSYNC 42 1 A NS");

        let dsync = crate::inline::dsync::DsyncRdata {
            rrtype: types::T_CSYNC,
            scheme: 1,
            port: 5360,
            target: "csync.example.".into(),
        };
        let line =
            write_presentation_rr("_dsync.example.com.", 300, types::T_DSYNC, &dsync.encode())
                .unwrap();
        assert_eq!(
            line,
            "_dsync.example.com. 300 IN DSYNC CSYNC NOTIFY 5360 csync.example."
        );
    }

    #[test]
    fn unknown_type_uses_rfc3597() {
        let line = write_presentation_rr("example.com.", 300, 999, &[0x00, 0xff]).unwrap();
        assert_eq!(line, "example.com. 300 IN TYPE999 \\# 2 00FF");
    }

    #[test]
    fn rrsig_still_requires_special_path() {
        let err = write_presentation_rr("example.com.", 300, types::T_RRSIG, &[0; 18]).unwrap_err();
        assert!(err.to_string().contains("rrsig_to_presentation"));
    }

    #[test]
    fn naptr_svcb_https_match_local_wire_round_trip() {
        let naptr = crate::rr::naptr::parse_presentation(
            r#"100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" replacement.example."#,
            "example.",
        )
        .unwrap();
        let naptr_line =
            write_presentation_rr("example.com.", 300, types::T_NAPTR, &naptr).unwrap();
        assert_eq!(
            naptr_line,
            format!(
                "example.com. 300 IN NAPTR {}",
                crate::rr::naptr::to_presentation(&naptr).unwrap()
            )
        );

        let svcb = crate::rr::svcb::parse_presentation(
            "1 svc.example.com. alpn=h2,h3 port=443 ipv4hint=192.0.2.1",
            "example.",
        )
        .unwrap();
        let svcb_line = write_presentation_rr("example.com.", 300, types::T_SVCB, &svcb).unwrap();
        assert_eq!(
            svcb_line,
            "example.com. 300 IN SVCB 1 svc.example.com. alpn=h2,h3 port=443 ipv4hint=192.0.2.1"
        );

        let https = crate::rr::svcb::parse_presentation("0 .", "example.").unwrap();
        let https_line =
            write_presentation_rr("example.com.", 300, types::T_HTTPS, &https).unwrap();
        assert_eq!(https_line, "example.com. 300 IN HTTPS 0 .");
    }

    #[test]
    fn nsec3_presentation_keeps_hash_and_types() {
        let mut rd = vec![1, 0];
        rd.extend_from_slice(&0u16.to_be_bytes());
        rd.push(0);
        rd.push(20);
        rd.extend_from_slice(&[0x11; 20]);
        rd.extend_from_slice(&[0, 2, 0x40, 0x01]);
        let line = write_presentation_rr("abc.example.com.", 300, types::T_NSEC3, &rd).unwrap();
        assert_eq!(
            line,
            "abc.example.com. 300 IN NSEC3 1 0 0 - 248H248H248H248H248H248H248H248H A MX"
        );
    }
}
