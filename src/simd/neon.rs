//! Little-endian AArch64 parser kernels. Only full 16-byte chunks enter NEON.

use std::arch::aarch64::*;

#[inline]
pub(super) fn enabled(len: usize) -> bool {
    cfg!(all(target_endian = "little", not(feature = "force-scalar")))
        && len >= 16
        && (cfg!(target_feature = "neon") || super::CPU.neon)
}

// Narrow pairs of comparison bytes (00 or ff) to one nibble per input
// byte. Keep just one bit per nibble so clearing the low bit skips a match.
#[target_feature(enable = "neon")]
fn matches(mask: uint8x16_t) -> u64 {
    let packed = vshrn_n_u16::<4>(vreinterpretq_u16_u8(mask));
    vget_lane_u64::<0>(vreinterpret_u64_u8(packed)) & 0x1111_1111_1111_1111
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn simple_record(line: &[u8]) -> Option<&[u8]> {
    let (blocks, tail) = line.as_chunks::<16>();
    for (i, block) in blocks.iter().enumerate() {
        // SAFETY: the array contains exactly 16 readable bytes; unaligned is OK.
        let v = unsafe { vld1q_u8(block.as_ptr()) };
        let eq = |b| vceqq_u8(v, vdupq_n_u8(b));
        let parens = vorrq_u8(eq(b'('), eq(b')'));
        let quotes = vorrq_u8(eq(b'"'), eq(b'\\'));
        let mask = matches(vorrq_u8(eq(b';'), vorrq_u8(parens, quotes)));
        if mask != 0 {
            let pos = i * 16 + (mask.trailing_zeros() / 4) as usize;
            return (line[pos] == b';').then_some(&line[..pos]);
        }
    }
    let rest = super::classify::simple_record_scalar(tail)?;
    Some(&line[..blocks.len() * 16 + rest.len()])
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn lowercase_ascii(buf: &mut [u8]) {
    let (blocks, tail) = buf.as_chunks_mut::<16>();
    for block in blocks {
        // SAFETY: block is an exclusive, unaligned 16-byte array.
        unsafe {
            let v = vld1q_u8(block.as_ptr());
            let upper = vcltq_u8(vsubq_u8(v, vdupq_n_u8(b'A')), vdupq_n_u8(26));
            let lower = vorrq_u8(v, vandq_u8(upper, vdupq_n_u8(0x20)));
            vst1q_u8(block.as_mut_ptr(), lower);
        }
    }
    super::name::lowercase_scalar(tail);
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn validate_labels(bytes: &[u8]) -> bool {
    let (blocks, _) = bytes.as_chunks::<16>();
    let mut start = 0;
    for (i, block) in blocks.iter().enumerate() {
        // SAFETY: block contains exactly 16 readable bytes.
        let v = unsafe { vld1q_u8(block.as_ptr()) };
        let mut dots = matches(vceqq_u8(v, vdupq_n_u8(b'.')));
        while dots != 0 {
            let pos = i * 16 + (dots.trailing_zeros() / 4) as usize;
            if !(1..=63).contains(&(pos - start)) {
                return false;
            }
            start = pos + 1;
            dots &= dots - 1;
        }
    }
    super::name::validate_tail(bytes, blocks.len() * 16, start)
}
