//! Byte classification masks for zone-file structural scanning.

/// A comment ends the simple record. Earlier quoting, escapes or parentheses
/// require the stateful parser, even if a semicolon follows.
#[inline]
pub(crate) fn simple_record(line: &[u8]) -> Option<&[u8]> {
    #[cfg(target_arch = "aarch64")]
    if super::neon::enabled(line.len()) {
        // SAFETY: enabled checks the NEON target feature.
        return unsafe { super::neon::simple_record(line) };
    }
    simple_record_scalar(line)
}

#[inline]
pub(super) fn simple_record_scalar(line: &[u8]) -> Option<&[u8]> {
    let record = line.split(|&b| b == b';').next()?;
    (!record
        .iter()
        .any(|b| matches!(b, b'(' | b')' | b'"' | b'\\')))
    .then_some(record)
}

/// Bitmasks over 64-byte windows for structural characters.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClassMasks {
    pub newline: u64,
    pub blank: u64, // space or tab
    pub quote: u64,
    pub backslash: u64,
    pub semicolon: u64,
    pub lparen: u64,
    pub rparen: u64,
}

/// Classify `data` (up to 64 bytes) into structural bitmasks.
/// Bits correspond to byte positions 0..len (low bit = first byte).
pub fn classify_bytes(data: &[u8]) -> ClassMasks {
    let mut m = ClassMasks::default();
    let n = data.len().min(64);
    for (i, &b) in data[..n].iter().enumerate() {
        let bit = 1u64 << i;
        match b {
            b'\n' => m.newline |= bit,
            b' ' | b'\t' => m.blank |= bit,
            b'"' => m.quote |= bit,
            b'\\' => m.backslash |= bit,
            b';' => m.semicolon |= bit,
            b'(' => m.lparen |= bit,
            b')' => m.rparen |= bit,
            _ => {}
        }
    }
    m
}

/// Process an entire buffer in 64-byte windows, calling `f` for each window.
pub fn classify_buffer(data: &[u8], mut f: impl FnMut(usize, ClassMasks)) {
    let mut off = 0;
    while off < data.len() {
        let end = (off + 64).min(data.len());
        let masks = classify_bytes(&data[off..end]);
        f(off, masks);
        off = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_special_wins_across_blocks_and_tails() {
        let mut data = [b'a'; 112];
        for offset in 0..16 {
            for len in [15, 16, 17, 31, 32, 33, 64, 81] {
                let line = &mut data[offset..offset + len];
                for i in 0..len {
                    for &b in b";()\"\\\xff" {
                        line[i] = b;
                        if i + 1 < len {
                            line[i + 1] = if b == b';' { b'"' } else { b';' };
                        }
                        assert_eq!(simple_record(line), simple_record_scalar(line));
                    }
                    line[i..(i + 2).min(len)].fill(b'a');
                }
            }
        }
    }

    #[test]
    fn basic() {
        let m = classify_bytes(b"a b\t\"\\;()\n");
        assert_ne!(m.blank, 0);
        assert_ne!(m.quote, 0);
        assert_ne!(m.backslash, 0);
        assert_ne!(m.semicolon, 0);
        assert_ne!(m.lparen, 0);
        assert_ne!(m.rparen, 0);
        assert_ne!(m.newline, 0);
    }
}
