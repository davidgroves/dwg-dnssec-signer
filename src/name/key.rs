//! Canonical sort-key codec.
//!
//! Labels below the apex, closest-to-apex first, lowercased, each terminated
//! by `0x00`. Bytes `0x00`/`0x01` inside labels are escaped as `0x01 0x00` /
//! `0x01 0x01`. `memcmp` order equals RFC 4034 canonical order, and an
//! ancestor is a strict prefix of its descendants.

use std::cmp::Ordering;

/// Owned canonical sort key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SortKey(pub Vec<u8>);

impl SortKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// True if `self` is a strict prefix of `other` (i.e. ancestor).
    pub fn is_ancestor_of(&self, other: &SortKey) -> bool {
        other.0.starts_with(&self.0) && other.0.len() > self.0.len()
    }

    pub fn prefix_u64(&self) -> u64 {
        let mut buf = [0u8; 8];
        let n = self.0.len().min(8);
        buf[..n].copy_from_slice(&self.0[..n]);
        u64::from_be_bytes(buf)
    }
}

impl Ord for SortKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for SortKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Debug for SortKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SortKey({})", hex::encode(&self.0))
    }
}

/// Encode a presentation-form absolute name relative to `apex` into a sort key.
///
/// Both `name` and `apex` must be absolute (trailing '.'), lowercased or not
/// (this function lowercases). Returns `None` if `name` is not in or under `apex`.
pub fn encode_sort_key(name: &str, apex: &str) -> Option<SortKey> {
    let name = normalize_abs(name)?;
    let apex = normalize_abs(apex)?;
    if name != apex && !name.ends_with(&format!(".{apex}")) && apex != "." {
        // For root apex, everything is under it.
        if apex != "." {
            return None;
        }
    }
    if apex != "." && name != apex && !name.ends_with(&format!(".{apex}")) {
        return None;
    }

    let relative = if name == apex {
        ""
    } else if apex == "." {
        name.trim_end_matches('.')
    } else {
        let suffix = format!(".{apex}");
        name.strip_suffix(&suffix)?.trim_end_matches('.')
    };

    let mut key = Vec::new();
    if !relative.is_empty() {
        let labels: Vec<&str> = relative.split('.').collect();
        // Closest to apex first → reverse label order
        for label in labels.iter().rev() {
            push_escaped_label(&mut key, label.as_bytes());
        }
    }
    Some(SortKey(key))
}

fn normalize_abs(s: &str) -> Option<String> {
    let mut t = s.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    if !t.ends_with('.') {
        t.push('.');
    }
    Some(t)
}

fn push_escaped_label(out: &mut Vec<u8>, label: &[u8]) {
    for &b in label {
        match b {
            0x00 | 0x01 => {
                out.push(0x01);
                out.push(b);
            }
            _ => out.push(b),
        }
    }
    out.push(0x00);
}

/// Compare two absolute presentation names in RFC 4034 canonical order
/// relative to `apex`, using the sort-key codec.
pub fn canonical_cmp(a: &str, b: &str, apex: &str) -> Ordering {
    let ka = encode_sort_key(a, apex);
    let kb = encode_sort_key(b, apex);
    match (ka, kb) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestor_prefix() {
        let apex = "example.";
        let a = encode_sort_key("example.", apex).unwrap();
        let b = encode_sort_key("www.example.", apex).unwrap();
        let c = encode_sort_key("a.www.example.", apex).unwrap();
        assert!(a.is_ancestor_of(&b));
        assert!(b.is_ancestor_of(&c));
        assert!(a.is_ancestor_of(&c));
        assert!(!b.is_ancestor_of(&a));
    }

    #[test]
    fn order_matches_rfc4034_intuition() {
        let apex = "example.";
        // In canonical order, labels are compared from the right.
        // "a.example." < "b.example." < "a.b.example."? No:
        // Closest-to-apex first: key(a) = "a\0", key(b)="b\0", key(a.b)="b\0a\0"
        // so a < b < a.b? Actually b\0 < b\0a\0 so b < a.b, and a < b.
        assert_eq!(
            canonical_cmp("a.example.", "b.example.", apex),
            Ordering::Less
        );
        assert_eq!(
            canonical_cmp("b.example.", "a.b.example.", apex),
            Ordering::Less
        );
        // lakeforest.com before lakeforest-apts.com in canonical (hyphen > letters? )
        // Actually: both share no common labels under com.
        // key(lakeforest) = "lakeforest\0"
        // key(lakeforest-apts) = "lakeforest-apts\0"
        // '-' (0x2d) < letters? 't'=0x74, so after common prefix "lakeforest",
        // one ends (0x00) vs '-'. Terminator 0x00 < 0x2d, so lakeforest < lakeforest-apts.
        let apex = "com.";
        assert_eq!(
            canonical_cmp("lakeforest.com.", "lakeforest-apts.com.", apex),
            Ordering::Less
        );
    }

    #[test]
    fn root_apex() {
        let k = encode_sort_key("com.", ".").unwrap();
        assert!(!k.is_empty());
    }

    // RFC 4034 §6.1: compare label-wise from the rightmost label, labels
    // case-folded and compared as unsigned octets, a missing label sorting first.
    mod ordering {
        use super::*;
        use proptest::prelude::*;

        const APEX: &str = "example.";

        fn label() -> impl Strategy<Value = String> {
            // Mixed case, digits, `-`, `_` and `*` exercise folding and the
            // byte order around the 0x00 terminator.
            "[a-zA-Z0-9_*-]{1,6}"
        }

        fn rel_labels() -> impl Strategy<Value = Vec<String>> {
            proptest::collection::vec(label(), 0..5)
        }

        fn fqdn(labels: &[String]) -> String {
            let mut s = String::new();
            for l in labels {
                s.push_str(l);
                s.push('.');
            }
            s.push_str(APEX);
            s
        }

        /// Reference order: rightmost label first, lowercased, lexicographic.
        fn reference(labels: &[String]) -> Vec<Vec<u8>> {
            labels
                .iter()
                .rev()
                .map(|l| l.to_ascii_lowercase().into_bytes())
                .collect()
        }

        proptest! {
            #[test]
            fn reflexive(a in rel_labels()) {
                let n = fqdn(&a);
                prop_assert_eq!(canonical_cmp(&n, &n, APEX), Ordering::Equal);
                let k = encode_sort_key(&n, APEX).unwrap();
                prop_assert_eq!(k.cmp(&k), Ordering::Equal);
            }

            #[test]
            fn antisymmetric(a in rel_labels(), b in rel_labels()) {
                let (na, nb) = (fqdn(&a), fqdn(&b));
                prop_assert_eq!(
                    canonical_cmp(&na, &nb, APEX),
                    canonical_cmp(&nb, &na, APEX).reverse()
                );
            }

            #[test]
            fn transitive(a in rel_labels(), b in rel_labels(), c in rel_labels()) {
                let (na, nb, nc) = (fqdn(&a), fqdn(&b), fqdn(&c));
                let ab = canonical_cmp(&na, &nb, APEX);
                let bc = canonical_cmp(&nb, &nc, APEX);
                let ac = canonical_cmp(&na, &nc, APEX);
                if ab != Ordering::Greater && bc != Ordering::Greater {
                    prop_assert_ne!(ac, Ordering::Greater);
                }
                if ab == Ordering::Less && bc == Ordering::Less {
                    prop_assert_eq!(ac, Ordering::Less);
                }
            }

            #[test]
            fn matches_labelwise_reference(a in rel_labels(), b in rel_labels()) {
                let got = canonical_cmp(&fqdn(&a), &fqdn(&b), APEX);
                prop_assert_eq!(got, reference(&a).cmp(&reference(&b)));
            }

            #[test]
            fn case_insensitive(a in rel_labels(), b in rel_labels()) {
                let upper: Vec<String> = a.iter().map(|l| l.to_ascii_uppercase()).collect();
                prop_assert_eq!(
                    canonical_cmp(&fqdn(&a), &fqdn(&b), APEX),
                    canonical_cmp(&fqdn(&upper), &fqdn(&b), APEX)
                );
                prop_assert_eq!(
                    encode_sort_key(&fqdn(&a), APEX),
                    encode_sort_key(&fqdn(&upper), APEX)
                );
            }

            #[test]
            fn ancestor_is_strict_prefix_and_sorts_first(
                a in rel_labels(),
                extra in proptest::collection::vec(label(), 1..3),
            ) {
                // `extra` are labels added below `a` (leftmost).
                let mut child = extra.clone();
                child.extend(a.iter().cloned());
                let ka = encode_sort_key(&fqdn(&a), APEX).unwrap();
                let kc = encode_sort_key(&fqdn(&child), APEX).unwrap();
                prop_assert!(ka.is_ancestor_of(&kc));
                prop_assert!(!kc.is_ancestor_of(&ka));
                prop_assert_eq!(ka.cmp(&kc), Ordering::Less);
            }

            #[test]
            fn key_equality_iff_label_equality(a in rel_labels(), b in rel_labels()) {
                let same = reference(&a) == reference(&b);
                prop_assert_eq!(
                    encode_sort_key(&fqdn(&a), APEX) == encode_sort_key(&fqdn(&b), APEX),
                    same
                );
            }
        }

        #[test]
        fn out_of_zone_name_sorts_after_in_zone() {
            assert_eq!(
                canonical_cmp("a.example.", "a.other.", APEX),
                Ordering::Less
            );
            assert_eq!(
                canonical_cmp("a.other.", "a.example.", APEX),
                Ordering::Greater
            );
        }
    }
}
