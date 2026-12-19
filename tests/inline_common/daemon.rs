use super::{normalize_apex, tsig_cli_spec, write_zone_file, TSIG_NAME, TSIG_SECRET_B64};
use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

pub struct Daemon {
    pub child: Child,
    pub addr: String,
    pub control_url: Option<String>,
    pub control_token: Option<String>,
    /// `host:port` of the Prometheus scrape listener when enabled via [`DaemonBuilder::metrics`].
    pub metrics_addr: Option<String>,
    pub dir: TempDir,
    /// Keep external data_dir alive when owned by the test.
    _data_dir_keep: Option<PathBuf>,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub fn keygen(keys: &Path, zone: &str) {
    keygen_alg(keys, zone, "ed25519");
}

pub fn keygen_alg(keys: &Path, zone: &str, algorithm: &str) {
    let zone = normalize_apex(zone);
    assert_cmd::Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "keygen",
            "--zone",
            zone.trim_end_matches('.'),
            "--algorithm",
            algorithm,
            "--role",
            "csk",
            "--out-dir",
        ])
        .arg(keys)
        .assert()
        .success();
}

pub fn wait_ready(addr: &str, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            let err = child.stderr.take().map(|mut s| {
                let mut buf = String::new();
                let _ = s.read_to_string(&mut buf);
                buf
            });
            panic!(
                "inline serve exited early: {status}; stderr={}",
                err.unwrap_or_default()
            );
        }
        if TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_millis(50)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    panic!("timeout waiting for inline serve on {addr}");
}

#[derive(Clone, Debug)]
pub enum DenialModeCli {
    Nsec,
    Nsec3OptOut,
}

impl DenialModeCli {
    fn as_args(&self) -> Vec<&'static str> {
        match self {
            Self::Nsec => vec!["--denial", "nsec"],
            Self::Nsec3OptOut => vec!["--denial", "nsec3optout"],
        }
    }
}

#[derive(Default)]
pub struct DaemonBuilder {
    pub zone: Option<String>,
    pub input: Option<PathBuf>,
    pub key_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub memory_limit: Option<String>,
    pub config: Option<PathBuf>,
    pub upstream: Option<String>,
    pub refresh_secs: Option<u64>,
    pub notify: Vec<String>,
    pub ddns: Vec<String>,
    pub journal: Option<usize>,
    pub denial: Option<DenialModeCli>,
    pub tsig: bool,
    pub tsig_required: bool,
    pub upstream_tsig: bool,
    pub egress_tsig: bool,
    pub listen_udp: bool,
    pub no_bootstrap_zone: bool,
    /// Keygen algorithm (default ed25519). Use `mldsa44` for alg 18.
    pub algorithm: Option<String>,
    /// Pre-created TempDir to reuse (e.g. for config layouts).
    pub work_dir: Option<TempDir>,
    /// Control REST API listen (empty = off).
    pub control_listen: Option<String>,
    pub control_token: Option<String>,
    /// Prometheus scrape listen (`None` = off, the test default).
    pub metrics_listen: Option<String>,
}

impl DaemonBuilder {
    pub fn new() -> Self {
        Self {
            listen_udp: false,
            journal: Some(16),
            denial: Some(DenialModeCli::Nsec),
            ..Default::default()
        }
    }

    pub fn zone(mut self, z: &str) -> Self {
        self.zone = Some(normalize_apex(z));
        self
    }

    pub fn denial(mut self, d: DenialModeCli) -> Self {
        self.denial = Some(d);
        self
    }

    pub fn data_dir(mut self, p: PathBuf) -> Self {
        self.data_dir = Some(p);
        self
    }

    pub fn memory_limit(mut self, lim: &str) -> Self {
        self.memory_limit = Some(lim.to_string());
        self
    }

    pub fn upstream(mut self, addr: &str) -> Self {
        self.upstream = Some(addr.to_string());
        self
    }

    pub fn refresh_secs(mut self, s: u64) -> Self {
        self.refresh_secs = Some(s);
        self
    }

    pub fn notify_peer(mut self, peer: &str) -> Self {
        self.notify.push(peer.to_string());
        self
    }

    pub fn ddns_peer(mut self, peer: &str) -> Self {
        self.ddns.push(peer.to_string());
        self
    }

    pub fn journal(mut self, n: usize) -> Self {
        self.journal = Some(n);
        self
    }

    pub fn with_tsig(mut self) -> Self {
        self.tsig = true;
        self
    }

    pub fn tsig_required(mut self) -> Self {
        self.tsig = true;
        self.tsig_required = true;
        self
    }

    pub fn with_upstream_tsig(mut self) -> Self {
        self.tsig = true;
        self.upstream_tsig = true;
        self
    }

    pub fn with_egress_tsig(mut self) -> Self {
        self.tsig = true;
        self.egress_tsig = true;
        self
    }

    pub fn udp(mut self) -> Self {
        self.listen_udp = true;
        self
    }

    pub fn no_input(mut self) -> Self {
        self.no_bootstrap_zone = true;
        self
    }

    pub fn algorithm(mut self, alg: &str) -> Self {
        self.algorithm = Some(alg.to_string());
        self
    }

    pub fn config(mut self, path: PathBuf) -> Self {
        self.config = Some(path);
        self
    }

    /// Build a single-zone secondary via TOML (CLI `--serve` always requires `--input`).
    fn materialize_secondary_config(&mut self, dir: &Path) -> PathBuf {
        let zone = self
            .zone
            .clone()
            .unwrap_or_else(|| "example.com.".to_string());
        let keys = dir.join("keys");
        fs::create_dir_all(&keys).unwrap();
        if self.key_dir.is_none() {
            keygen(&keys, &zone);
        }
        let key_dir = self.key_dir.clone().unwrap_or_else(|| keys.clone());

        let upstream = self
            .upstream
            .clone()
            .expect("no_input secondary requires upstream");
        let denial = match self.denial.as_ref().unwrap_or(&DenialModeCli::Nsec) {
            DenialModeCli::Nsec => "nsec",
            DenialModeCli::Nsec3OptOut => "nsec3optout",
        };
        let journal = self.journal.unwrap_or(16);
        let refresh = self.refresh_secs.unwrap_or(3600);
        let mut notify_lines = String::new();
        if !self.notify.is_empty() {
            notify_lines.push_str("[zones.egress]\n");
            notify_lines.push_str("notify = [");
            for (i, n) in self.notify.iter().enumerate() {
                if i > 0 {
                    notify_lines.push_str(", ");
                }
                notify_lines.push_str(&format!("\"{n}\""));
            }
            notify_lines.push_str("]\n");
        }

        let mut tsig_block = String::new();
        let mut listen_tsig = String::new();
        let mut ingress_tsig = String::new();
        let mut egress_tsig = String::new();
        if self.tsig || self.upstream_tsig || self.egress_tsig || self.tsig_required {
            let secret = dir.join("secrets/xfer.b64");
            write_tsig_secret(&secret);
            tsig_block = tsig_toml_snippet("secrets/xfer.b64");
            if self.tsig || self.tsig_required {
                listen_tsig =
                    format!("[zones.listen]\ntsig = [\"{TSIG_NAME}\"]\ntsig_required = true\n");
            }
            if self.upstream_tsig || self.tsig {
                ingress_tsig = format!("upstream_tsig = \"{TSIG_NAME}\"\n");
            }
            if self.egress_tsig {
                if notify_lines.is_empty() {
                    notify_lines.push_str("[zones.egress]\n");
                }
                egress_tsig = format!("notify_tsig = \"{TSIG_NAME}\"\n");
            }
        }

        let cfg_path = dir.join("secondary.toml");
        // Relative key_dir from config file directory.
        let key_rel = if key_dir.starts_with(dir) {
            key_dir
                .strip_prefix(dir)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        } else {
            key_dir.to_string_lossy().into_owned()
        };
        fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = true
log_level = "error"
log_format = "text"
metrics_listen = ""
[paths]
keys_root = "keys"
{tsig_block}
[[zones]]
name = "{zone}"
key_dir = "{key_rel}"
[zones.denial]
mode = "{mode}"
[zones.signing]
journal = {journal}
[zones.ingress]
upstream = "{upstream}"
refresh_secs = {refresh}
{ingress_tsig}{listen_tsig}{notify_lines}{egress_tsig}
"#,
                zone = zone,
                key_rel = key_rel,
                mode = denial,
                journal = journal,
                upstream = upstream,
                refresh = refresh,
                tsig_block = tsig_block,
                ingress_tsig = ingress_tsig,
                listen_tsig = listen_tsig,
                notify_lines = notify_lines,
                egress_tsig = egress_tsig,
            ),
        )
        .unwrap();
        cfg_path
    }

    pub fn work_dir(mut self, dir: TempDir) -> Self {
        self.work_dir = Some(dir);
        self
    }

    pub fn control(mut self, listen: &str, token: &str) -> Self {
        self.control_listen = Some(listen.to_string());
        self.control_token = Some(token.to_string());
        self
    }

    /// Enable the Prometheus scrape endpoint on a free loopback port.
    pub fn metrics(mut self) -> Self {
        self.metrics_listen = Some(format!("127.0.0.1:{}", free_port()));
        self
    }

    pub fn input(mut self, path: PathBuf) -> Self {
        self.input = Some(path);
        self
    }

    pub fn key_dir(mut self, path: PathBuf) -> Self {
        self.key_dir = Some(path);
        self
    }

    pub fn start(mut self) -> Daemon {
        let dir = self
            .work_dir
            .take()
            .unwrap_or_else(|| TempDir::new().unwrap());
        let port = free_port();
        let addr = format!("127.0.0.1:{port}");
        let bin = assert_cmd::cargo::cargo_bin("dwg-dnssec-signer-inline");
        let mut cmd = Command::new(&bin);
        cmd.arg("serve");

        // CLI single-zone mode always requires --input; upstream-only secondaries
        // must go through --config (loader bootstraps via AXFR).
        if self.config.is_none() && self.no_bootstrap_zone {
            let cfg = self.materialize_secondary_config(dir.path());
            self.config = Some(cfg);
        }

        if let Some(cfg) = &self.config {
            cmd.arg("--config").arg(cfg);
            cmd.arg("--listen").arg(&addr);
            if !self.listen_udp {
                cmd.arg("--no-udp");
            }
            cmd.args([
                "--metrics-listen",
                self.metrics_listen.as_deref().unwrap_or(""),
                "--log-level",
                "error",
                "--log-format",
                "text",
            ]);
        } else {
            let zone = self
                .zone
                .clone()
                .unwrap_or_else(|| "example.com.".to_string());
            let alg = self
                .algorithm
                .clone()
                .unwrap_or_else(|| "ed25519".to_string());
            let keys = self.key_dir.clone().unwrap_or_else(|| {
                let k = dir.path().join("keys");
                fs::create_dir_all(&k).unwrap();
                keygen_alg(&k, &zone, &alg);
                k
            });
            let input = if self.no_bootstrap_zone {
                None
            } else {
                Some(self.input.clone().unwrap_or_else(|| {
                    let z = dir
                        .path()
                        .join(format!("{}.zone", zone.trim_end_matches('.')));
                    write_zone_file(&z, &zone, 1);
                    z
                }))
            };

            cmd.args(["--zone", zone.trim_end_matches('.')]);
            cmd.args(["--listen", &addr]);
            if !self.listen_udp {
                cmd.arg("--no-udp");
            }
            cmd.args([
                "--metrics-listen",
                self.metrics_listen.as_deref().unwrap_or(""),
                "--log-level",
                "error",
                "--log-format",
                "text",
            ]);
            if let Some(d) = &self.denial {
                cmd.args(d.as_args());
            }
            if let Some(j) = self.journal {
                cmd.args(["--journal", &j.to_string()]);
            }
            cmd.arg("--key-dir").arg(&keys);
            if let Some(inp) = &input {
                cmd.arg("--input").arg(inp);
            }
            if let Some(up) = &self.upstream {
                cmd.args(["--upstream", up]);
            }
            if let Some(rs) = self.refresh_secs {
                cmd.args(["--refresh-secs", &rs.to_string()]);
            }
            for n in &self.notify {
                cmd.args(["--notify", n]);
            }
            for n in &self.ddns {
                cmd.args(["--ddns-peer", n]);
            }
            if self.tsig {
                cmd.args(["--tsig-key", &tsig_cli_spec()]);
            }
            if self.tsig_required {
                cmd.arg("--tsig-required");
            }
            if self.upstream_tsig {
                cmd.args(["--upstream-tsig-key", &tsig_cli_spec()]);
            }
            if self.egress_tsig {
                cmd.args(["--egress-tsig-key", &tsig_cli_spec()]);
            }
            if let Some(dd) = &self.data_dir {
                fs::create_dir_all(dd).unwrap();
                cmd.arg("--data-dir").arg(dd);
            }
            if let Some(lim) = &self.memory_limit {
                cmd.args(["--memory-limit", lim]);
            }
        }

        let control_url =
            if let (Some(listen), Some(token)) = (&self.control_listen, &self.control_token) {
                let port = if listen.ends_with(":0") {
                    free_port()
                } else {
                    // Use as-is when caller picked a concrete port.
                    listen
                        .rsplit_once(':')
                        .and_then(|(_, p)| p.parse().ok())
                        .unwrap_or_else(free_port)
                };
                let bind = format!("127.0.0.1:{port}");
                cmd.args(["--control-listen", &bind, "--control-token", token]);
                Some(format!("http://{bind}"))
            } else {
                None
            };

        cmd.env_remove("DWG_LOG_LEVEL")
            .env_remove("RUST_LOG")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let child = cmd.spawn().expect("spawn inline serve");
        let mut daemon = Daemon {
            child,
            addr: addr.clone(),
            control_url: control_url.clone(),
            control_token: self.control_token.clone(),
            metrics_addr: self.metrics_listen.clone(),
            dir,
            _data_dir_keep: self.data_dir.clone(),
        };
        wait_ready(&daemon.addr, &mut daemon.child);
        if let Some(url) = &control_url {
            wait_control_ready(url, &mut daemon.child);
        }
        daemon
    }
}

fn wait_control_ready(url: &str, child: &mut Child) {
    let health = format!("{}/health", url.trim_end_matches('/'));
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("inline serve exited early while waiting for control: {status}");
        }
        if ureq::get(&health).call().is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    panic!("timeout waiting for control API on {url}");
}

/// Write a TSIG secret file (base64 only) for TOML `secret_file`.
pub fn write_tsig_secret(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, TSIG_SECRET_B64).unwrap();
}

/// Helper: materialize keys under `keys_root/<apex_without_dot>/`.
pub fn keygen_under_root(keys_root: &Path, zone: &str) {
    let leaf = normalize_apex(zone);
    let dir = keys_root.join(leaf.trim_end_matches('.'));
    fs::create_dir_all(&dir).unwrap();
    keygen(&dir, &leaf);
}

pub fn tsig_toml_snippet(secret_rel: &str) -> String {
    format!(
        r#"
[[tsig.keys]]
name = "{TSIG_NAME}"
algorithm = "hmac-sha512"
secret_file = "{secret_rel}"
"#
    )
}
