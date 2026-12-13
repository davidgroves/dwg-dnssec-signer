//! DNS names and canonical sort keys.

pub mod key;
pub mod wire;

pub use key::{canonical_cmp, encode_sort_key, SortKey};
pub use wire::{labels_of, to_wire_name, wire_name_from_presentation};
