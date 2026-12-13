//! SIMD helpers for DNS names.

/// Lowercase ASCII bytes in place (A-Z → a-z). Non-ASCII left unchanged.
pub fn lowercase_ascii(buf: &mut [u8]) {
    #[cfg(target_arch = "aarch64")]
    if super::neon::enabled(buf.len()) {
        // SAFETY: enabled checks the NEON target feature.
        return unsafe { super::neon::lowercase_ascii(buf) };
    }
    lowercase_scalar(buf);
}

#[inline]
pub(super) fn lowercase_scalar(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        if b.is_ascii_uppercase() {
            *b = b.to_ascii_lowercase();
        }
    }
}

/// Find positions of '.' in `name`. Returns offsets into `name`.
pub fn find_dots(name: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < name.len() {
        if let Some(rel) = memchr::memchr(b'.', &name[i..]) {
            out.push(i + rel);
            i += rel + 1;
        } else {
            break;
        }
    }
    out
}

/// Validate that each label between dots is 1..=63 octets.
/// `name` may be absolute (trailing '.') or relative.
pub fn validate_label_lengths(name: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    let bytes = if name.last() == Some(&b'.') {
        &name[..name.len() - 1]
    } else {
        name
    };
    if bytes.is_empty() {
        return true; // root
    }
    #[cfg(target_arch = "aarch64")]
    if super::neon::enabled(bytes.len()) {
        // SAFETY: enabled checks the NEON target feature.
        return unsafe { super::neon::validate_labels(bytes) };
    }
    validate_tail(bytes, 0, 0)
}

/// `start` can precede `offset` if a label crosses the last full vector.
#[inline]
pub(super) fn validate_tail(bytes: &[u8], offset: usize, mut start: usize) -> bool {
    for (i, &b) in bytes.iter().enumerate().skip(offset) {
        if b == b'.' {
            let len = i - start;
            if len == 0 || len > 63 {
                return false;
            }
            start = i + 1;
        }
    }
    let len = bytes.len() - start;
    len > 0 && len <= 63
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unaligned_lowercase_preserves_non_ascii_and_canaries() {
        for offset in 0..16 {
            for len in [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 256] {
                let mut buf = [b'X'; 288];
                let range = offset..offset + len;
                for (i, b) in buf[range.clone()].iter_mut().enumerate() {
                    *b = (i as u8).wrapping_add(b'A');
                }
                let mut expected = buf;
                lowercase_scalar(&mut expected[range.clone()]);
                lowercase_ascii(&mut buf[range]);
                assert_eq!(buf, expected);
            }
        }
    }

    #[test]
    fn unaligned_labels_and_cross_block_dots() {
        for offset in 0..16 {
            for first in [0, 1, 14, 15, 16, 17, 31, 32, 62, 63, 64, 65] {
                for second in [0, 1, 15, 16, 17, 63, 64] {
                    let mut buf = [0xff; 160];
                    let labels = &mut buf[offset..offset + first + second + 2];
                    labels[first] = b'.';
                    labels[first + second + 1] = b'.';
                    for bytes in [&labels[..labels.len() - 1], &labels[..]] {
                        let inner = bytes.strip_suffix(b".").unwrap_or(bytes);
                        assert_eq!(
                            validate_label_lengths(bytes),
                            inner.is_empty() || validate_tail(inner, 0, 0)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn lower() {
        let mut b = *b"AbC.COM.";
        lowercase_ascii(&mut b);
        assert_eq!(&b, b"abc.com.");
    }

    #[test]
    fn dots() {
        assert_eq!(find_dots(b"a.b.com."), vec![1, 3, 7]);
    }

    #[test]
    fn labels() {
        assert!(validate_label_lengths(b"example.com."));
        assert!(validate_label_lengths(b"."));
        assert!(!validate_label_lengths(b"a..com."));
        assert!(!validate_label_lengths(&vec![b'a'; 64]));
    }
}
