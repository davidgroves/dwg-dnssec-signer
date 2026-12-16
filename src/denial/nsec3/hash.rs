use crate::name::wire::to_wire_name;
use crate::simd::sha1::sha1_nsec3;
use anyhow::Result;

pub fn nsec3_hash_owner(owner: &str, salt: &[u8], iterations: u16) -> Result<[u8; 20]> {
    let wire = to_wire_name(owner)?;
    Ok(sha1_nsec3(&wire, salt, iterations))
}

/// Base32hex (RFC 4648 §7, lowercase) decode without padding.
pub fn base32hex_decode(s: &str) -> Result<Vec<u8>> {
    const ALPHA: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
    let mut bits: u32 = 0;
    let mut nbits: u32 = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        let c = c.to_ascii_lowercase();
        let val = ALPHA
            .iter()
            .position(|&a| a == c)
            .ok_or_else(|| anyhow::anyhow!("bad base32hex"))? as u32;
        bits = (bits << 5) | val;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
            bits &= (1 << nbits) - 1;
        }
    }
    Ok(out)
}

/// Base32hex (RFC 4648 §7, lowercase) encode without padding.
pub fn base32hex_encode(data: &[u8]) -> String {
    const ALPHA: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::new();
    let mut buffer = 0u64;
    let mut bits = 0;
    for &b in data {
        buffer = (buffer << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(ALPHA[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHA[idx] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5155_example_hash() {
        // RFC 5155 Appendix A: salt aabbccdd, 12 iterations.
        let salt = hex::decode("aabbccdd").unwrap();
        let cases = [
            ("a.example.", "35mthgpgcu1qg68fab165klnsnk3dpvl"),
            ("example.", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
        ];
        for (owner, expect) in cases {
            let h = nsec3_hash_owner(owner, &salt, 12).unwrap();
            assert_eq!(base32hex_encode(&h), expect, "owner {owner}");
        }
    }
}
