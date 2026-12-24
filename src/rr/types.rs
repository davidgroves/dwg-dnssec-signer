//! DNS RR type numbers and mnemonics.

pub type RrType = u16;

pub const T_A: RrType = 1;
pub const T_NS: RrType = 2;
pub const T_CNAME: RrType = 5;
pub const T_SOA: RrType = 6;
pub const T_PTR: RrType = 12;
pub const T_HINFO: RrType = 13;
pub const T_MX: RrType = 15;
pub const T_TXT: RrType = 16;
pub const T_AAAA: RrType = 28;
pub const T_SRV: RrType = 33;
pub const T_NAPTR: RrType = 35;
pub const T_DNAME: RrType = 39;
pub const T_APL: RrType = 42;
pub const T_DS: RrType = 43;
pub const T_SSHFP: RrType = 44;
pub const T_RRSIG: RrType = 46;
pub const T_NSEC: RrType = 47;
pub const T_DNSKEY: RrType = 48;
pub const T_NSEC3: RrType = 50;
pub const T_NSEC3PARAM: RrType = 51;
pub const T_TLSA: RrType = 52;
/// Extensible Delegation Indirection (TEMPORARY IANA allocation).
pub const T_DELEGPARAM: RrType = 54;
pub const T_CDS: RrType = 59;
pub const T_CDNSKEY: RrType = 60;
pub const T_OPENPGPKEY: RrType = 61;
pub const T_CSYNC: RrType = 62;
pub const T_ZONEMD: RrType = 63;
pub const T_SVCB: RrType = 64;
pub const T_HTTPS: RrType = 65;
/// Generalized NOTIFY endpoint discovery ([RFC 9859](https://www.rfc-editor.org/rfc/rfc9859.html)).
pub const T_DSYNC: RrType = 66;
pub const T_CAA: RrType = 257;
/// Extensible Delegation (TEMPORARY IANA allocation, NS-omitting).
pub const T_DELEG: RrType = 61440;
pub const T_ANY: RrType = 255;

/// True when this type creates a zone cut (NS, DNAME, or DELEG).
pub fn creates_zone_cut(t: RrType) -> bool {
    matches!(t, T_NS | T_DNAME | T_DELEG)
}

/// Authoritative types signed at a delegation (DS and DELEG).
pub fn signed_at_cut(t: RrType) -> bool {
    matches!(t, T_DS | T_DELEG)
}

/// Types that belong in the NSEC/NSEC3 bitmap at a cut.
pub fn bitmap_at_cut(t: RrType) -> bool {
    matches!(t, T_NS | T_DS | T_DELEG)
}

/// Types stripped from input when resigning from scratch.
pub fn is_dnssec_meta(t: RrType) -> bool {
    matches!(t, T_RRSIG | T_NSEC | T_NSEC3 | T_NSEC3PARAM)
}

/// Apex DNSSEC key / parental signaling types replaced by local policy on ingress.
pub fn is_apex_dnssec_material(t: RrType) -> bool {
    matches!(t, T_DNSKEY | T_CDS | T_CDNSKEY | T_CSYNC)
}

/// True when inbound XFR/UPDATE should drop this RR before unsigned apply.
pub fn is_stripped_inbound(t: RrType) -> bool {
    is_dnssec_meta(t) || t == T_ZONEMD
}

/// Types whose RDATA contains domain names that must be lowercased for
/// canonical form (RFC 4034 §6.2).
pub fn rdata_has_dname(t: RrType) -> bool {
    matches!(
        t,
        T_NS | T_CNAME
            | T_SOA
            | T_PTR
            | T_MX
            | T_HINFO
            | T_SRV
            | T_NAPTR
            | T_DNAME
            | T_RRSIG
            | T_NSEC
            | T_DSYNC
    )
}

pub fn rr_type_from_str(s: &str) -> Option<RrType> {
    let u = s.to_ascii_uppercase();
    Some(match u.as_str() {
        "A" => T_A,
        "NS" => T_NS,
        "CNAME" => T_CNAME,
        "SOA" => T_SOA,
        "PTR" => T_PTR,
        "HINFO" => T_HINFO,
        "MX" => T_MX,
        "TXT" => T_TXT,
        "AAAA" => T_AAAA,
        "SRV" => T_SRV,
        "NAPTR" => T_NAPTR,
        "DNAME" => T_DNAME,
        "APL" => T_APL,
        "DS" => T_DS,
        "SSHFP" => T_SSHFP,
        "RRSIG" => T_RRSIG,
        "NSEC" => T_NSEC,
        "DNSKEY" => T_DNSKEY,
        "NSEC3" => T_NSEC3,
        "NSEC3PARAM" => T_NSEC3PARAM,
        "TLSA" => T_TLSA,
        "DELEGPARAM" => T_DELEGPARAM,
        "CDS" => T_CDS,
        "CDNSKEY" => T_CDNSKEY,
        "OPENPGPKEY" => T_OPENPGPKEY,
        "CSYNC" => T_CSYNC,
        "ZONEMD" => T_ZONEMD,
        "SVCB" => T_SVCB,
        "HTTPS" => T_HTTPS,
        "DSYNC" => T_DSYNC,
        "CAA" => T_CAA,
        "DELEG" => T_DELEG,
        _ => {
            if let Some(rest) = u.strip_prefix("TYPE") {
                return rest.parse().ok();
            }
            return None;
        }
    })
}

pub fn rr_type_to_str(t: RrType) -> String {
    match t {
        T_A => "A".into(),
        T_NS => "NS".into(),
        T_CNAME => "CNAME".into(),
        T_SOA => "SOA".into(),
        T_PTR => "PTR".into(),
        T_HINFO => "HINFO".into(),
        T_MX => "MX".into(),
        T_TXT => "TXT".into(),
        T_AAAA => "AAAA".into(),
        T_SRV => "SRV".into(),
        T_NAPTR => "NAPTR".into(),
        T_DNAME => "DNAME".into(),
        T_APL => "APL".into(),
        T_DS => "DS".into(),
        T_SSHFP => "SSHFP".into(),
        T_RRSIG => "RRSIG".into(),
        T_NSEC => "NSEC".into(),
        T_DNSKEY => "DNSKEY".into(),
        T_NSEC3 => "NSEC3".into(),
        T_NSEC3PARAM => "NSEC3PARAM".into(),
        T_TLSA => "TLSA".into(),
        T_DELEGPARAM => "DELEGPARAM".into(),
        T_CDS => "CDS".into(),
        T_CDNSKEY => "CDNSKEY".into(),
        T_OPENPGPKEY => "OPENPGPKEY".into(),
        T_CSYNC => "CSYNC".into(),
        T_ZONEMD => "ZONEMD".into(),
        T_SVCB => "SVCB".into(),
        T_HTTPS => "HTTPS".into(),
        T_DSYNC => "DSYNC".into(),
        T_CAA => "CAA".into(),
        T_DELEG => "DELEG".into(),
        other => format!("TYPE{other}"),
    }
}

/// Hot types handled by the fast-path parser.
pub fn is_hot_type(t: RrType) -> bool {
    matches!(
        t,
        T_A | T_NS
            | T_CNAME
            | T_SOA
            | T_PTR
            | T_MX
            | T_TXT
            | T_AAAA
            | T_SRV
            | T_DNAME
            | T_DS
            | T_DNSKEY
    )
}
