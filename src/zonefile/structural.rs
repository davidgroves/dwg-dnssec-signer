//! Structural scan: find line starts suitable as chunk boundaries.

/// Scan `data` and return byte offsets of lines that begin with a non-blank,
/// non-comment, non-directive character (candidate owner names), provided the
/// line starts outside any parenthesised record or quoted string.
///
/// Comments (`;` to end-of-line, outside quotes) are honoured: comment text
/// never affects paren/quote state and never yields a boundary.
pub fn scan_line_starts(data: &[u8]) -> (Vec<usize>, bool /*ends_inside_paren_or_quote*/) {
    let mut starts = Vec::new();
    let mut in_quote = false;
    let mut in_comment = false;
    let mut escaped = false;
    let mut paren: i32 = 0;
    let mut at_line_start = true;

    for (i, &b) in data.iter().enumerate() {
        if in_comment {
            if b == b'\n' {
                in_comment = false;
                at_line_start = true;
            }
            continue;
        }
        if escaped {
            escaped = false;
            at_line_start = false;
            continue;
        }
        match b {
            b'\\' => {
                if at_line_start && paren == 0 && !in_quote {
                    starts.push(i);
                }
                escaped = true;
                at_line_start = false;
            }
            b'"' => {
                in_quote = !in_quote;
                at_line_start = false;
            }
            b';' if !in_quote => {
                in_comment = true;
                at_line_start = false;
            }
            b'(' if !in_quote => {
                paren += 1;
                at_line_start = false;
            }
            b')' if !in_quote => {
                paren = paren.saturating_sub(1);
                at_line_start = false;
            }
            b'\n' => {
                at_line_start = true;
            }
            b' ' | b'\t' | b'\r' => {
                if at_line_start {
                    // Leading blank: blank-owner continuation line, never a
                    // chunk boundary for this line.
                    at_line_start = false;
                }
            }
            _ => {
                if at_line_start {
                    if b != b'$' && paren == 0 && !in_quote {
                        starts.push(i);
                    }
                    at_line_start = false;
                }
            }
        }
    }
    (starts, paren > 0 || in_quote)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_owners() {
        let data = b"example.com. 3600 IN A 1.2.3.4\nwww.example.com. 3600 IN A 1.2.3.5\n";
        let (starts, open) = scan_line_starts(data);
        assert!(!open);
        assert_eq!(starts[0], 0);
        assert!(starts.len() >= 2);
        assert_eq!(&data[starts[1]..starts[1] + 3], b"www");
    }

    #[test]
    fn comment_parens_do_not_desync() {
        // '(' and '"' inside a comment must not affect state; the next real
        // owner line is still a boundary.
        let data =
            b"example.com. 3600 IN A 1.2.3.4 ; comment ( \" \nwww.example.com. 3600 IN A 1.2.3.5\n";
        let (starts, open) = scan_line_starts(data);
        assert!(!open);
        assert_eq!(starts.len(), 2);
        assert_eq!(&data[starts[1]..starts[1] + 3], b"www");
    }

    #[test]
    fn parenthesised_record_has_no_inner_boundary() {
        let data = b"example.com. 3600 IN SOA ns1. host. (\n 2024010101 7200 3600 1209600 3600 )\nwww.example.com. 3600 IN A 1.2.3.5\n";
        let (starts, open) = scan_line_starts(data);
        assert!(!open);
        // SOA owner and www only; continuation lines inside parens excluded.
        assert_eq!(starts.len(), 2);
        assert_eq!(&data[starts[1]..starts[1] + 3], b"www");
    }

    #[test]
    fn directives_and_continuations_are_not_boundaries() {
        let data = b"$ORIGIN example.com.\n$TTL 3600\nexample.com. 3600 IN A 1.2.3.4\n 3600 IN A 1.2.3.5\n";
        let (starts, open) = scan_line_starts(data);
        assert!(!open);
        assert_eq!(starts.len(), 1);
    }
}
