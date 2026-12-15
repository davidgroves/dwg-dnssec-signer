//! Control-plane privileges (read / operator / admin).

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Privilege bits for control API users and minted API keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Privs {
    pub read: bool,
    pub operator: bool,
    pub admin: bool,
}

impl Privs {
    pub fn break_glass() -> Self {
        Self {
            read: true,
            operator: true,
            admin: true,
        }
    }

    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_subset_of(self, other: Self) -> bool {
        (!self.read || other.read)
            && (!self.operator || other.operator)
            && (!self.admin || other.admin)
    }

    pub fn intersect(self, other: Self) -> Self {
        Self {
            read: self.read && other.read,
            operator: self.operator && other.operator,
            admin: self.admin && other.admin,
        }
    }

    pub fn as_strings(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.read {
            out.push("read");
        }
        if self.operator {
            out.push("operator");
        }
        if self.admin {
            out.push("admin");
        }
        out
    }

    pub fn from_names(names: &[String]) -> Self {
        let mut p = Self::empty();
        for n in names {
            match n.trim().to_ascii_lowercase().as_str() {
                "read" => p.read = true,
                "operator" | "write" | "ops" => p.operator = true,
                "admin" | "globaladmin" => p.admin = true,
                _ => {}
            }
        }
        // operator implies read for ergonomics
        if p.operator || p.admin {
            p.read = true;
        }
        if p.admin {
            p.operator = true;
        }
        p
    }
}

/// Map IdP group membership to privileges.
pub fn map_groups_to_privs(
    groups: &[String],
    read_groups: &[String],
    operator_groups: &[String],
    admin_groups: &[String],
) -> Privs {
    let mut p = Privs::empty();
    for g in groups {
        let g = g.trim();
        if g.is_empty() {
            continue;
        }
        if admin_groups.iter().any(|x| x.eq_ignore_ascii_case(g)) {
            p.admin = true;
        }
        if operator_groups.iter().any(|x| x.eq_ignore_ascii_case(g)) {
            p.operator = true;
        }
        if read_groups.iter().any(|x| x.eq_ignore_ascii_case(g)) {
            p.read = true;
        }
    }
    if p.operator || p.admin {
        p.read = true;
    }
    if p.admin {
        p.operator = true;
    }
    p
}

pub fn split_groups_header(raw: &str) -> Vec<String> {
    raw.split([',', ' ', ';'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subset_and_escalate() {
        let owner = Privs {
            read: true,
            operator: true,
            admin: false,
        };
        assert!(Privs {
            read: true,
            operator: false,
            admin: false
        }
        .is_subset_of(owner));
        assert!(!Privs::break_glass().is_subset_of(owner));
    }

    #[test]
    fn group_map() {
        let p = map_groups_to_privs(
            &["dwg-signer-ops".into()],
            &["dwg-signer-read".into()],
            &["dwg-signer-ops".into()],
            &["dwg-signer-admin".into()],
        );
        assert!(p.read && p.operator && !p.admin);
    }
}
