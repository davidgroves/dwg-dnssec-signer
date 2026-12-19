//! Tenant groups: catalog/zone scope plus view/operate/keyroll/keys/tenant_admin.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use utoipa::ToSchema;

use crate::inline::state::InlineZone;

/// Privilege bits granted on one tenant group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TenantPrivs {
    pub view: bool,
    pub operate: bool,
    pub keyroll: bool,
    pub keys: bool,
    pub tenant_admin: bool,
}

impl TenantPrivs {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn view_only() -> Self {
        Self {
            view: true,
            ..Self::default()
        }
    }

    pub fn any(self) -> bool {
        self.view || self.operate || self.keyroll || self.keys || self.tenant_admin
    }

    pub fn union(self, other: Self) -> Self {
        Self {
            view: self.view || other.view,
            operate: self.operate || other.operate,
            keyroll: self.keyroll || other.keyroll,
            keys: self.keys || other.keys,
            tenant_admin: self.tenant_admin || other.tenant_admin,
        }
        .imply()
    }

    pub fn imply(mut self) -> Self {
        if self.operate || self.keyroll || self.keys || self.tenant_admin {
            self.view = true;
        }
        self
    }

    pub fn is_subset_of(self, other: Self) -> bool {
        (!self.view || other.view)
            && (!self.operate || other.operate)
            && (!self.keyroll || other.keyroll)
            && (!self.keys || other.keys)
            && (!self.tenant_admin || other.tenant_admin)
    }

    pub fn as_strings(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.view {
            out.push("view");
        }
        if self.operate {
            out.push("operate");
        }
        if self.keyroll {
            out.push("keyroll");
        }
        if self.keys {
            out.push("keys");
        }
        if self.tenant_admin {
            out.push("tenant_admin");
        }
        out
    }

    pub fn from_names(names: &[String]) -> Self {
        let mut p = Self::empty();
        for n in names {
            match n.trim().to_ascii_lowercase().as_str() {
                "view" | "read" => p.view = true,
                "operate" | "ops" | "write" => p.operate = true,
                "keyroll" | "rollover" => p.keyroll = true,
                "keys" | "key" => p.keys = true,
                "tenant_admin" | "tenant-admin" => p.tenant_admin = true,
                _ => {}
            }
        }
        p.imply()
    }

    pub fn without_sensitive_defaults(self) -> Self {
        Self {
            view: self.view,
            operate: self.operate,
            keyroll: self.keyroll,
            keys: false,
            tenant_admin: false,
        }
        .imply()
    }
}

/// IdP group → privileges on a tenant group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthzGrant {
    pub idp_group: String,
    #[serde(default)]
    pub privileges: Vec<String>,
}

/// Named tenant group bound to catalogs and/or explicit zones.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthzGroup {
    pub name: String,
    #[serde(default)]
    pub idp_groups: Vec<String>,
    #[serde(default)]
    pub catalogs: Vec<String>,
    #[serde(default)]
    pub zones: Vec<String>,
    #[serde(default)]
    pub grants: Vec<AuthzGrant>,
    /// `toml` or `api`. Not required on write.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
}

impl AuthzGroup {
    pub fn normalize(mut self) -> Self {
        self.name = self.name.trim().to_string();
        self.idp_groups = clean_list(&self.idp_groups);
        self.catalogs = self
            .catalogs
            .iter()
            .map(|s| InlineZone::normalize_owner(s))
            .filter(|s| !s.is_empty() && s != ".")
            .collect();
        self.zones = self
            .zones
            .iter()
            .map(|s| InlineZone::normalize_owner(s))
            .filter(|s| !s.is_empty() && s != ".")
            .collect();
        for g in &mut self.grants {
            g.idp_group = g.idp_group.trim().to_string();
            g.privileges = clean_list(&g.privileges);
        }
        self.grants.retain(|g| !g.idp_group.is_empty());
        self
    }

    pub fn covers_zone(&self, apex: &str, catalog: Option<&str>) -> bool {
        let apex = InlineZone::normalize_owner(apex);
        if self.zones.iter().any(|z| z == &apex) {
            return true;
        }
        if self.catalogs.iter().any(|c| c == &apex) {
            return true;
        }
        if let Some(cat) = catalog {
            let cat = InlineZone::normalize_owner(cat);
            if self.catalogs.iter().any(|c| c == &cat) {
                return true;
            }
        }
        false
    }
}

/// Grant held by the current caller on one tenant group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TenantGrant {
    pub group: String,
    pub privileges: TenantPrivs,
}

/// API-key binding to a tenant group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiKeyGroupGrant {
    pub name: String,
    #[serde(default)]
    pub privileges: Vec<String>,
}

fn clean_list(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for s in items {
        let t = s.trim();
        if t.is_empty() {
            continue;
        }
        let key = t.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(t.to_string());
        }
    }
    out
}

fn idp_has(groups: &[String], want: &str) -> bool {
    groups.iter().any(|g| g.eq_ignore_ascii_case(want))
}

/// TOML groups win on name clash; API-only groups persist.
pub fn merge_groups(toml: &[AuthzGroup], stored: &[AuthzGroup]) -> Vec<AuthzGroup> {
    let mut map: BTreeMap<String, AuthzGroup> = BTreeMap::new();
    for g in stored {
        let mut g = g.clone().normalize();
        g.source = "api".into();
        if !g.name.is_empty() {
            map.insert(g.name.to_ascii_lowercase(), g);
        }
    }
    for g in toml {
        let mut g = g.clone().normalize();
        g.source = "toml".into();
        if !g.name.is_empty() {
            map.insert(g.name.to_ascii_lowercase(), g);
        }
    }
    map.into_values().collect()
}

/// Map IdP membership onto tenant grants.
pub fn grants_from_idp(idp_groups: &[String], groups: &[AuthzGroup]) -> Vec<TenantGrant> {
    let mut out = Vec::new();
    for g in groups {
        let mut privs = TenantPrivs::empty();
        let mut member = false;
        for ig in &g.idp_groups {
            if idp_has(idp_groups, ig) {
                member = true;
            }
        }
        for grant in &g.grants {
            if idp_has(idp_groups, &grant.idp_group) {
                member = true;
                privs = privs.union(TenantPrivs::from_names(&grant.privileges));
            }
        }
        if member {
            if !privs.any() {
                privs = TenantPrivs::view_only();
            }
            out.push(TenantGrant {
                group: g.name.clone(),
                privileges: privs,
            });
        }
    }
    out
}

pub fn grants_from_api_key(
    bindings: &[ApiKeyGroupGrant],
    groups: &[AuthzGroup],
) -> Vec<TenantGrant> {
    let mut out = Vec::new();
    for b in bindings {
        let name = b.name.trim();
        if name.is_empty() {
            continue;
        }
        if !groups.iter().any(|g| g.name.eq_ignore_ascii_case(name)) {
            continue;
        }
        let privs = TenantPrivs::from_names(&b.privileges);
        if !privs.any() {
            continue;
        }
        out.push(TenantGrant {
            group: groups
                .iter()
                .find(|g| g.name.eq_ignore_ascii_case(name))
                .map(|g| g.name.clone())
                .unwrap_or_else(|| name.to_string()),
            privileges: privs,
        });
    }
    out
}

pub fn union_grant_privs(grants: &[TenantGrant]) -> TenantPrivs {
    grants
        .iter()
        .fold(TenantPrivs::empty(), |acc, g| acc.union(g.privileges))
}

pub fn zone_privs_for(
    apex: &str,
    catalog: Option<&str>,
    grants: &[TenantGrant],
    groups: &[AuthzGroup],
) -> TenantPrivs {
    let mut acc = TenantPrivs::empty();
    for grant in grants {
        if groups
            .iter()
            .any(|g| g.name.eq_ignore_ascii_case(&grant.group) && g.covers_zone(apex, catalog))
        {
            acc = acc.union(grant.privileges);
        }
    }
    acc
}

pub fn find_group<'a>(groups: &'a [AuthzGroup], name: &str) -> Option<&'a AuthzGroup> {
    groups.iter().find(|g| g.name.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alpha() -> AuthzGroup {
        AuthzGroup {
            name: "alpha".into(),
            idp_groups: vec!["alpha-staff".into()],
            catalogs: vec!["alpha.catalog.".into()],
            zones: vec!["legacy.alpha.".into()],
            grants: vec![
                AuthzGrant {
                    idp_group: "alpha-view".into(),
                    privileges: vec!["view".into()],
                },
                AuthzGrant {
                    idp_group: "alpha-ops".into(),
                    privileges: vec!["view".into(), "operate".into(), "keyroll".into()],
                },
            ],
            source: String::new(),
        }
        .normalize()
    }

    #[test]
    fn grant_union_and_imply() {
        let p = TenantPrivs::from_names(&["operate".into(), "keyroll".into()]);
        assert!(p.view && p.operate && p.keyroll && !p.keys);
        let u = TenantPrivs::view_only().union(p);
        assert!(u.operate && u.keyroll);
    }

    #[test]
    fn catalog_and_zone_cover() {
        let g = alpha();
        assert!(g.covers_zone("alpha.catalog.", Some("alpha.catalog.")));
        assert!(g.covers_zone("member.example.", Some("alpha.catalog.")));
        assert!(g.covers_zone("legacy.alpha.", None));
        assert!(!g.covers_zone("other.example.", None));
        assert!(!g.covers_zone("member.example.", Some("other.catalog.")));
    }

    #[test]
    fn idp_grants_view_vs_ops() {
        let groups = vec![alpha()];
        let view = grants_from_idp(&["alpha-view".into()], &groups);
        assert_eq!(view.len(), 1);
        assert!(view[0].privileges.view && !view[0].privileges.keyroll);
        let ops = grants_from_idp(&["alpha-ops".into()], &groups);
        assert!(ops[0].privileges.operate && ops[0].privileges.keyroll);
        let staff = grants_from_idp(&["alpha-staff".into()], &groups);
        assert!(staff[0].privileges.view && !staff[0].privileges.operate);
    }

    #[test]
    fn toml_wins_merge() {
        let stored = AuthzGroup {
            name: "alpha".into(),
            zones: vec!["old.example.".into()],
            ..Default::default()
        };
        let merged = merge_groups(&[alpha()], &[stored]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].source, "toml");
        assert!(merged[0].zones.iter().any(|z| z == "legacy.alpha."));
    }

    #[test]
    fn subset_mint_rejects_escalation() {
        let have = TenantPrivs::from_names(&["view".into(), "operate".into()]);
        let want = TenantPrivs::from_names(&["keyroll".into()]);
        assert!(!want.is_subset_of(have));
        assert!(TenantPrivs::view_only().is_subset_of(have));
    }

    #[test]
    fn api_key_bindings_skip_unknown_groups() {
        let groups = vec![alpha()];
        let grants = grants_from_api_key(
            &[
                ApiKeyGroupGrant {
                    name: "alpha".into(),
                    privileges: vec!["view".into(), "keyroll".into()],
                },
                ApiKeyGroupGrant {
                    name: "other".into(),
                    privileges: vec!["view".into()],
                },
            ],
            &groups,
        );
        assert_eq!(grants.len(), 1);
        assert!(grants[0].privileges.keyroll);
        let privs = zone_privs_for("member.example.", Some("alpha.catalog."), &grants, &groups);
        assert!(privs.view && privs.keyroll);
        let foreign = zone_privs_for("other.example.", None, &grants, &groups);
        assert!(!foreign.view);
    }
}
