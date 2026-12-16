//! `_backend-version` TXT (draft-ubbink-dnsop-backend-serial-zoneversion).
//!
//! ZONEVERSION type BACKEND-SERIAL uses Private Use code 246 until IANA assigns
//! a permanent value. No released secondary/client consumes this yet.

use crate::apex_txt::{decode_txt, encode_txt};
use crate::name::{encode_sort_key, SortKey};
use crate::rr::types;
use crate::rr::OwnerBlock;
use anyhow::Result;

/// ZONEVERSION TYPE for BACKEND-SERIAL (Private Use; PowerDNS playground uses 246).
pub const ZONEVERSION_TYPE_BACKEND_SERIAL: u8 = 246;

/// Leftmost label for the draft underscore name.
pub const BACKEND_VERSION_LABEL: &str = "_backend-version";

/// Absolute owner for `_backend-version` under `apex` (trailing dot).
pub fn owner_name(apex: &str) -> String {
    let apex = apex.trim().trim_end_matches('.');
    if apex.is_empty() {
        format!("{BACKEND_VERSION_LABEL}.")
    } else {
        format!("{BACKEND_VERSION_LABEL}.{apex}.")
    }
}

/// Sort key for the `_backend-version` owner under `apex`.
pub fn owner_key(apex: &str) -> Result<SortKey> {
    let owner = owner_name(apex);
    encode_sort_key(&owner, apex).ok_or_else(|| anyhow::anyhow!("sort key for {owner}"))
}

/// True when `owner` is the `_backend-version` name for `apex`.
pub fn is_backend_version_owner(owner: &str, apex: &str) -> bool {
    let o = normalize(owner);
    o == owner_name(apex)
}

/// Render TXT RDATA: decimal unsigned serial as a single character-string.
pub fn encode_serial_txt(serial: u32) -> Result<Vec<u8>> {
    encode_txt(&serial.to_string())
}

/// Decode a `_backend-version` TXT RDATA to its presentation string.
pub fn decode_serial_txt(rdata: &[u8]) -> Result<String> {
    decode_txt(rdata)
}

/// Build an [`OwnerBlock`] with a single TXT RR for offline/inline inject.
pub fn make_owner_block(apex: &str, serial: u32, ttl: u32) -> Result<OwnerBlock> {
    let owner = owner_name(apex);
    let key = owner_key(apex)?;
    let mut block = OwnerBlock::new(key, owner);
    block.push(types::T_TXT, ttl, encode_serial_txt(serial)?);
    Ok(block)
}

/// `(ttl, rdata)` for the single owned TXT.
pub fn desired_txt(serial: u32, ttl: u32) -> Result<(u32, Vec<u8>)> {
    Ok((ttl, encode_serial_txt(serial)?))
}

fn normalize(owner: &str) -> String {
    let mut o = owner.trim().to_ascii_lowercase();
    if !o.ends_with('.') {
        o.push('.');
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_under_apex() {
        assert_eq!(owner_name("example.com."), "_backend-version.example.com.");
        assert_eq!(owner_name("example.com"), "_backend-version.example.com.");
        assert!(is_backend_version_owner(
            "_backend-version.example.com.",
            "example.com."
        ));
        assert!(!is_backend_version_owner("example.com.", "example.com."));
    }

    #[test]
    fn txt_roundtrip() {
        let w = encode_serial_txt(2025101099).unwrap();
        assert_eq!(decode_serial_txt(&w).unwrap(), "2025101099");
    }
}
