//! SHA-1 for NSEC3 hashing.
//!
//! Single hashes delegate to aws-lc-rs, which dispatches to available
//! implementations on x86_64 and AArch64. Batch hashing
//! (`sha1_nsec3_batch`) additionally parallelises across independent owner
//! names with rayon — the effective multi-buffer strategy for the many short
//! (single-block) NSEC3 inputs. A portable scalar implementation is retained
//! as `sha1_hash_scalar` for cross-checking in tests.

use rayon::prelude::*;

pub type Sha1Digest = [u8; 20];

const H0: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

/// Hash arbitrary data with SHA-1 (hardware-accelerated where available).
pub fn sha1_hash(data: &[u8]) -> Sha1Digest {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    let mut out = [0u8; 20];
    out.copy_from_slice(d.as_ref());
    out
}

/// Portable scalar SHA-1 (reference / fallback, used by tests).
pub fn sha1_hash_scalar(data: &[u8]) -> Sha1Digest {
    let mut state = H0;
    let mut buf = [0u8; 64];
    let mut filled = 0usize;
    let mut total = 0u64;

    for &b in data {
        buf[filled] = b;
        filled += 1;
        total += 1;
        if filled == 64 {
            sha1_compress(&mut state, &buf);
            filled = 0;
        }
    }

    buf[filled] = 0x80;
    filled += 1;
    if filled > 56 {
        for i in filled..64 {
            buf[i] = 0;
        }
        sha1_compress(&mut state, &buf);
        filled = 0;
    }
    for i in filled..56 {
        buf[i] = 0;
    }
    let bits = total * 8;
    buf[56..64].copy_from_slice(&bits.to_be_bytes());
    sha1_compress(&mut state, &buf);

    let mut out = [0u8; 20];
    for (i, w) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// NSEC3 hash per RFC 5155 §5: IH(0) = H(owner ‖ salt),
/// IH(k) = H(IH(k-1) ‖ salt); result is IH(iterations).
pub fn sha1_nsec3(wire_name: &[u8], salt: &[u8], iterations: u16) -> Sha1Digest {
    // Fast path avoids allocation for the common short-name case.
    let mut stack = [0u8; 256];
    let need = wire_name.len() + salt.len();
    let mut digest = if need <= stack.len() {
        stack[..wire_name.len()].copy_from_slice(wire_name);
        stack[wire_name.len()..need].copy_from_slice(salt);
        sha1_hash(&stack[..need])
    } else {
        let mut buf = Vec::with_capacity(need);
        buf.extend_from_slice(wire_name);
        buf.extend_from_slice(salt);
        sha1_hash(&buf)
    };
    for _ in 0..iterations {
        let need = 20 + salt.len();
        if need <= stack.len() {
            stack[..20].copy_from_slice(&digest);
            stack[20..need].copy_from_slice(salt);
            digest = sha1_hash(&stack[..need]);
        } else {
            let mut buf = Vec::with_capacity(need);
            buf.extend_from_slice(&digest);
            buf.extend_from_slice(salt);
            digest = sha1_hash(&buf);
        }
    }
    digest
}

/// Batch NSEC3 hashing over many wire names (same salt/iterations).
/// Parallel across names when the batch is large enough.
pub fn sha1_nsec3_batch(wire_names: &[&[u8]], salt: &[u8], iterations: u16) -> Vec<Sha1Digest> {
    if wire_names.len() >= 16 {
        wire_names
            .par_iter()
            .map(|w| sha1_nsec3(w, salt, iterations))
            .collect()
    } else {
        wire_names
            .iter()
            .map(|w| sha1_nsec3(w, salt, iterations))
            .collect()
    }
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];

    for i in 0..80 {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
            20..=39 => (b ^ c ^ d, 0x6ed9eba1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
            _ => (b ^ c ^ d, 0xca62c1d6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(w[i]);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty() {
        let d = sha1_hash(b"");
        assert_eq!(hex::encode(d), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn abc() {
        let d = sha1_hash(b"abc");
        assert_eq!(hex::encode(d), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn scalar_matches_accelerated() {
        use sha1::{Digest, Sha1};
        for len in [0, 3, 55, 56, 63, 64, 65, 119, 120, 127, 128, 200] {
            let data = vec![0xab; len];
            let expected: Sha1Digest = Sha1::digest(&data).into();
            assert_eq!(sha1_hash(&data), expected, "AWS-LC length {len}");
            assert_eq!(sha1_hash_scalar(&data), expected, "scalar length {len}");
        }
    }

    #[test]
    fn batch_matches_single() {
        let wires: Vec<Vec<u8>> = (0..40)
            .map(|i| {
                vec![
                    3, b'a', b'b', i as u8, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
                ]
            })
            .collect();
        let refs: Vec<&[u8]> = wires.iter().map(|w| w.as_slice()).collect();
        for (salt, iterations) in [(&[][..], 0), (&b"\xaa\xbb\xcc\xdd"[..], 12)] {
            let expected: Vec<_> = refs
                .iter()
                .map(|w| sha1_nsec3(w, salt, iterations))
                .collect();
            for n in [0, 1, 15, 16, 17, 40] {
                let batch = sha1_nsec3_batch(&refs[..n], salt, iterations);
                assert_eq!(batch, expected[..n]);
            }
        }
    }
}
