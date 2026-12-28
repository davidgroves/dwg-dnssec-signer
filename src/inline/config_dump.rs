//! Secret-safe config dump and effective-TOML crystallization.
//!
//! - **Loaded**: last successfully parsed [`FileConfig`] (defaults filled by serde),
//!   with secrets redacted.
//! - **Effective**: that snapshot with CLI overrides and boot-time daemon bindings
//!   crystallised into TOML fields so the file would recreate the running process
//!   (soft-reload zone-disruptive skips are not reverse-engineered).

use crate::inline::config::FileConfig;
use crate::inline::observe::get_log_level;
use crate::inline::reload::{BootDaemonSnapshot, CliOverrides};
use anyhow::{Context, Result};
use serde_json::Value as JsonValue;

const REDACTED: &str = "<redacted>";

/// Keys whose string/table values must never leave the process.
const SECRET_KEYS: &[&str] = &[
    "secret_base64",
    "control_token",
    "pin",
    "password",
    "username",
];

/// Apply CLI overrides onto a raw file config (daemon section only).
pub fn apply_cli_overrides_to_file(raw: &mut FileConfig, o: &CliOverrides) {
    if let Some(l) = &o.listen {
        raw.daemon.listen = l.clone();
    }
    if o.no_udp {
        raw.daemon.listen_udp = false;
    }
    if let Some(m) = &o.metrics_listen {
        raw.daemon.metrics_listen = m.clone();
    }
    if let Some(c) = &o.control_listen {
        raw.daemon.control_listen = c.clone();
    }
    if let Some(t) = &o.control_token {
        raw.daemon.control_token = t.clone();
        // Inline token supersedes a file path for a self-contained dump.
        raw.daemon.control_token_file = None;
    }
    if let Some(e) = &o.otlp_endpoint {
        raw.daemon.otlp.endpoint = Some(e.clone());
    }
    if let Some(l) = &o.log_level {
        raw.daemon.log_level = l.clone();
    }
    if let Some(f) = &o.log_format {
        raw.daemon.log_format = f.clone();
    }
    if let Some(lim) = o.memory_limit {
        raw.daemon.memory_limit = format_memory_limit_toml(lim);
    }
    if let Some(mode) = &o.hostname_target_dnssec {
        raw.daemon.hostname_target_dnssec = mode.clone();
    }
    if o.ignore_bad_import_zonemd {
        raw.daemon.ignore_bad_import_zonemd = true;
    }
}

/// Overlay boot-time daemon bindings that soft reload cannot change.
pub fn apply_boot_daemon_to_file(raw: &mut FileConfig, boot: &BootDaemonSnapshot) {
    raw.daemon.listen = boot.listen.clone();
    raw.daemon.listen_udp = boot.listen_udp;
    raw.daemon.control_listen = boot.control_listen.clone();
    // Prefer file path when present and boot token matches empty file token case;
    // always crystallise the live token value (redacted later).
    raw.daemon.control_token = boot.control_token.clone();
    if !boot.control_token.is_empty() {
        raw.daemon.control_token_file = None;
    }
    raw.daemon.metrics_listen = boot.metrics_listen.clone();
    raw.daemon.log_format = boot.log_format.clone();
    if let Some(lim) = boot.memory_limit {
        raw.daemon.memory_limit = format_memory_limit_toml(lim);
    } else {
        raw.daemon.memory_limit.clear();
    }
    raw.daemon.single_outgoing_xfr = boot.single_outgoing_xfr;
    raw.daemon.otlp.endpoint = boot.otlp_endpoint.clone();
    raw.daemon.otlp.service_name = boot.otlp_service_name.clone();
}

/// Overlay the live observe log level (may differ after `PUT /v1/log-level`).
pub fn apply_live_log_level(raw: &mut FileConfig) {
    if let Some(level) = get_log_level() {
        raw.daemon.log_level = level.as_str().to_string();
    }
}

/// Build the effective (crystallised) config from a loaded snapshot.
pub fn crystallize_effective(
    loaded: &FileConfig,
    overrides: &CliOverrides,
    boot: &BootDaemonSnapshot,
) -> FileConfig {
    let mut raw = loaded.clone();
    apply_cli_overrides_to_file(&mut raw, overrides);
    // Boot wins for restart-only bindings (what is actually listening).
    apply_boot_daemon_to_file(&mut raw, boot);
    apply_live_log_level(&mut raw);
    raw
}

/// Redact secrets in a serializable config value (JSON or via TOML→JSON).
pub fn redact_json(value: &mut JsonValue) {
    match value {
        JsonValue::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                let secret = SECRET_KEYS.iter().any(|s| s.eq_ignore_ascii_case(&k));
                if secret {
                    if let Some(v) = map.get_mut(&k) {
                        if !v.is_null() {
                            *v = JsonValue::String(REDACTED.into());
                        }
                    }
                    continue;
                }
                if let Some(v) = map.get_mut(&k) {
                    if k.eq_ignore_ascii_case("argv") {
                        redact_argv(v);
                    } else if matches!(
                        k.as_str(),
                        "url" | "endpoint" | "otlp_endpoint" | "bootstrap"
                    ) {
                        redact_url_field(v);
                    } else {
                        redact_json(v);
                    }
                }
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                redact_json(item);
            }
        }
        _ => {}
    }
}

fn redact_argv(v: &mut JsonValue) {
    let JsonValue::Array(items) = v else {
        return;
    };
    for (i, item) in items.iter_mut().enumerate() {
        if i == 0 {
            continue;
        }
        if item.is_string() {
            *item = JsonValue::String(REDACTED.into());
        }
    }
}

fn redact_url_field(v: &mut JsonValue) {
    match v {
        JsonValue::String(s) => {
            if let Some(clean) = strip_url_secrets(s) {
                *s = clean;
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                redact_url_field(item);
            }
        }
        _ => {}
    }
}

/// Strip userinfo and query from URLs that look like `scheme://…`.
fn strip_url_secrets(s: &str) -> Option<String> {
    let s = s.trim();
    let scheme_end = s.find("://")?;
    let rest = &s[scheme_end + 3..];
    let (authority, path_q) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let hostport = match authority.rfind('@') {
        Some(i) => &authority[i + 1..],
        None => authority,
    };
    if hostport == authority && !path_q.contains('?') {
        return None;
    }
    let path = match path_q.find('?') {
        Some(i) => &path_q[..i],
        None => path_q,
    };
    Some(format!("{}://{}{}", &s[..scheme_end], hostport, path))
}

/// Serialize `FileConfig` to redacted TOML (last successfully loaded file; defaults filled).
pub fn loaded_config_toml(raw: &FileConfig) -> Result<String> {
    to_redacted_toml(
        raw,
        &format!(
            "# Loaded config (last successful parse). Secrets replaced with {REDACTED}.\n\
             # Comments and key order from the original file are lost.\n"
        ),
    )
}

/// Serialize crystallised config to redacted TOML text with a header comment.
pub fn effective_config_toml(
    loaded: &FileConfig,
    overrides: &CliOverrides,
    boot: &BootDaemonSnapshot,
) -> Result<String> {
    let effective = crystallize_effective(loaded, overrides, boot);
    to_redacted_toml(
        &effective,
        &format!(
            "# Effective config crystallised from loaded TOML + CLI overrides + boot bindings.\n\
             # Secrets replaced with {REDACTED}. Comments and key order from the original file are lost.\n\
             # Soft-reload zone-disruptive skips (denial/data_dir/…) are not reverse-engineered here.\n"
        ),
    )
}

fn to_redacted_toml(raw: &FileConfig, header: &str) -> Result<String> {
    let mut v = serde_json::to_value(raw).context("serialize config")?;
    redact_json(&mut v);
    strip_nulls(&mut v);
    let toml_val: toml::Value =
        serde_json::from_value(v).context("json→toml value for config dump")?;
    let body = toml::to_string_pretty(&toml_val).context("encode config TOML")?;
    Ok(format!("{header}{body}"))
}

/// TOML has no null; drop JSON nulls (from `Option::None`) before conversion.
fn strip_nulls(v: &mut JsonValue) {
    match v {
        JsonValue::Object(map) => {
            map.retain(|_, val| !val.is_null());
            for val in map.values_mut() {
                strip_nulls(val);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                strip_nulls(item);
            }
        }
        _ => {}
    }
}

fn format_memory_limit_toml(n: usize) -> String {
    const G: usize = 1024 * 1024 * 1024;
    const M: usize = 1024 * 1024;
    const K: usize = 1024;
    if n >= G && n.is_multiple_of(G) {
        format!("{}G", n / G)
    } else if n >= M && n.is_multiple_of(M) {
        format!("{}M", n / M)
    } else if n >= K && n.is_multiple_of(K) {
        format!("{}K", n / K)
    } else {
        n.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hsm::{HsmSection, KmipServerConfig, Pkcs11ServerConfig};
    use crate::inline::config::{DaemonSection, FileConfig, TsigKeySection, TsigSection};
    use std::path::PathBuf;

    fn sample_raw() -> FileConfig {
        FileConfig {
            version: 1,
            daemon: DaemonSection {
                control_token: "super-secret-token".into(),
                control_listen: "127.0.0.1:9101".into(),
                memory_limit: "8G".into(),
                otlp: crate::inline::config::OtlpSection {
                    endpoint: Some("https://user:pass@collector.example/v1/logs?token=x".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            paths: Default::default(),
            sig0: Default::default(),
            tsig: TsigSection {
                keys: vec![TsigKeySection {
                    name: "xfer.".into(),
                    algorithm: "hmac-sha256".into(),
                    secret_file: None,
                    secret_base64: Some("dGVzdHNlY3JldHRlc3RzZWNyZXQ=".into()),
                }],
            },
            templates: vec![],
            catalogs: vec![],
            zones: vec![],
            authz: Default::default(),
            hooks: None,
            review: None,
            hsm: HsmSection {
                destroy_on_remove: true,
                pkcs11: vec![Pkcs11ServerConfig {
                    id: "soft".into(),
                    module: PathBuf::from("/lib/softhsm.so"),
                    slot: Some(0),
                    token_label: None,
                    pin: Some("1234".into()),
                    pin_file: None,
                }],
                kmip: vec![KmipServerConfig {
                    id: "cosmian".into(),
                    endpoint: "127.0.0.1:5696".into(),
                    username: Some("admin".into()),
                    password: Some("hunter2".into()),
                    password_file: None,
                    tls_ca: None,
                    tls_client_cert: None,
                    tls_client_key: None,
                    insecure: true,
                    tls_server_name: None,
                    connect_timeout_secs: 10,
                    read_timeout_secs: 30,
                    write_timeout_secs: 30,
                    pool_size: 8,
                }],
                tpm: vec![],
            },
        }
    }

    #[test]
    fn redacts_known_secrets_from_toml() {
        let raw = sample_raw();
        let s = loaded_config_toml(&raw).unwrap();
        assert!(!s.contains("super-secret-token"), "{s}");
        assert!(!s.contains("dGVzdHNlY3JldHRlc3RzZWNyZXQ="), "{s}");
        assert!(!s.contains("hunter2"), "{s}");
        assert!(!s.contains("\"1234\""), "{s}");
        assert!(!s.contains("user:pass"), "{s}");
        assert!(s.contains(REDACTED), "{s}");
        assert!(
            s.contains(&format!("control_token = \"{REDACTED}\"")),
            "{s}"
        );
        assert!(
            s.contains(&format!("secret_base64 = \"{REDACTED}\"")),
            "{s}"
        );
        assert!(s.contains(&format!("pin = \"{REDACTED}\"")), "{s}");
        assert!(s.contains(&format!("password = \"{REDACTED}\"")), "{s}");
        assert!(s.contains(&format!("username = \"{REDACTED}\"")), "{s}");
        assert!(
            s.contains("endpoint = \"https://collector.example/v1/logs\""),
            "{s}"
        );
    }

    #[test]
    fn crystallize_applies_cli_and_boot() {
        let loaded = sample_raw();
        let overrides = CliOverrides {
            listen: Some("0.0.0.0:53".into()),
            memory_limit: Some(4 * 1024 * 1024 * 1024),
            log_level: Some("debug".into()),
            ..Default::default()
        };
        let boot = BootDaemonSnapshot {
            listen: "0.0.0.0:53".into(),
            listen_udp: true,
            control_listen: "127.0.0.1:9101".into(),
            control_token: "boot-token".into(),
            metrics_listen: "127.0.0.1:9100".into(),
            memory_limit: Some(4 * 1024 * 1024 * 1024),
            single_outgoing_xfr: false,
            log_format: "json".into(),
            otlp_endpoint: None,
            otlp_service_name: None,
        };
        let toml = effective_config_toml(&loaded, &overrides, &boot).unwrap();
        assert!(toml.contains("listen = \"0.0.0.0:53\""), "{toml}");
        assert!(toml.contains("memory_limit = \"4G\""), "{toml}");
        assert!(!toml.contains("boot-token"), "{toml}");
        assert!(!toml.contains("super-secret-token"), "{toml}");
        assert!(toml.contains(REDACTED), "{toml}");
    }

    #[test]
    fn strip_url_userinfo_and_query() {
        assert_eq!(
            strip_url_secrets("https://a:b@host/path?x=1").as_deref(),
            Some("https://host/path")
        );
        assert_eq!(strip_url_secrets("not-a-url"), None);
    }
}
