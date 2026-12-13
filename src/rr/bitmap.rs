//! NSEC/NSEC3 type bitmaps (RFC 4034 / 5155).

use super::types::RrType;
use std::collections::HashMap;

/// Wire-format type bitmap (window blocks).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct TypeBitmap(pub Vec<u8>);

impl TypeBitmap {
    pub fn from_types(types: &[RrType]) -> Self {
        let mut sorted = types.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut windows: [[u8; 32]; 256] = [[0; 32]; 256];
        let mut used = [false; 256];
        for &t in &sorted {
            let window = (t / 256) as usize;
            let octet = ((t % 256) / 8) as usize;
            let bit = 7 - ((t % 256) % 8) as u8;
            windows[window][octet] |= 1 << bit;
            used[window] = true;
        }
        let mut out = Vec::new();
        for w in 0..256 {
            if !used[w] {
                continue;
            }
            // Trim trailing zero octets
            let mut len = 32;
            while len > 0 && windows[w][len - 1] == 0 {
                len -= 1;
            }
            out.push(w as u8);
            out.push(len as u8);
            out.extend_from_slice(&windows[w][..len]);
        }
        TypeBitmap(out)
    }

    pub fn contains(&self, t: RrType) -> bool {
        let window = (t / 256) as u8;
        let mut i = 0;
        while i + 2 <= self.0.len() {
            let w = self.0[i];
            let len = self.0[i + 1] as usize;
            i += 2;
            if i + len > self.0.len() {
                return false;
            }
            if w == window {
                let octet = ((t % 256) / 8) as usize;
                let bit = 7 - ((t % 256) % 8) as u8;
                if octet < len {
                    return self.0[i + octet] & (1 << bit) != 0;
                }
                return false;
            }
            i += len;
        }
        false
    }

    pub fn to_presentation_list(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 2 <= self.0.len() {
            let w = self.0[i] as u16;
            let len = self.0[i + 1] as usize;
            i += 2;
            for octet in 0..len {
                let byte = self.0[i + octet];
                for bit in 0..8 {
                    if byte & (1 << (7 - bit)) != 0 {
                        let t = w * 256 + (octet as u16) * 8 + bit as u16;
                        out.push(super::types::rr_type_to_str(t));
                    }
                }
            }
            i += len;
        }
        out
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Interns type bitmaps to small u32 ids (com has only a handful of distinct ones).
#[derive(Default)]
pub struct TypeBitmapInterner {
    to_id: HashMap<TypeBitmap, u32>,
    by_id: Vec<TypeBitmap>,
}

impl TypeBitmapInterner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn intern(&mut self, bm: TypeBitmap) -> u32 {
        if let Some(&id) = self.to_id.get(&bm) {
            return id;
        }
        let id = self.by_id.len() as u32;
        self.to_id.insert(bm.clone(), id);
        self.by_id.push(bm);
        id
    }

    pub fn get(&self, id: u32) -> Option<&TypeBitmap> {
        self.by_id.get(id as usize)
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rr::types::*;

    #[test]
    fn roundtrip() {
        let bm = TypeBitmap::from_types(&[T_A, T_NS, T_SOA, T_AAAA, T_RRSIG, T_NSEC]);
        assert!(bm.contains(T_A));
        assert!(bm.contains(T_NS));
        assert!(bm.contains(T_NSEC));
        assert!(!bm.contains(T_TXT));
        let list = bm.to_presentation_list();
        assert!(list.iter().any(|s| s == "A"));
        assert!(list.iter().any(|s| s == "NSEC"));
    }
}
