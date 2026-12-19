//! Blocking zone review gates (approve / reject via external programs).
//!
//! Distinct from lifecycle [`crate::crypto::rollover::hooks`]: those are
//! best-effort notifications; review is single-shot and fail-closed.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Pipeline stage presented to the review program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewStage {
    Unsigned,
    Signed,
}

impl ReviewStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "unsigned",
            Self::Signed => "signed",
        }
    }
}

/// Outcome of a successful script invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewDecision {
    Approve,
    Reject,
}

/// What the review program needs to inspect a zone version.
#[derive(Clone, Debug)]
pub struct ReviewRequest {
    pub zone: String,
    pub serial: Option<u32>,
    pub stage: ReviewStage,
    pub zonefile: PathBuf,
}

/// How to react when a review script rejects (inline publish only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionPolicy {
    #[default]
    Discard,
}

/// Review mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewMode {
    #[default]
    Off,
    Script,
    /// Inline periodic publish only: park the signed candidate (dump on disk,
    /// zone rolled back) until an operator approves/rejects via the control
    /// API / UI. No external program is run.
    Hold,
}

fn default_timeout_ms() -> u64 {
    60_000
}

/// Inline / shared review configuration (`[review]` / `[zones.review]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewConfig {
    #[serde(default)]
    pub mode: ReviewMode,
    /// Program + args (no shell). Required when `mode = "script"`.
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub on_reject: RejectionPolicy,
}

impl Default for ReviewConfig {
    fn default() -> Self {
        Self {
            mode: ReviewMode::Off,
            argv: Vec::new(),
            timeout_ms: default_timeout_ms(),
            on_reject: RejectionPolicy::Discard,
        }
    }
}

impl ReviewConfig {
    pub fn is_enabled(&self) -> bool {
        matches!(self.mode, ReviewMode::Script | ReviewMode::Hold)
    }

    /// True when publish should park for operator approval instead of running a script.
    pub fn is_hold(&self) -> bool {
        matches!(self.mode, ReviewMode::Hold)
    }

    /// Validate a parsed section. `Off` always ok; `Script` requires argv and discard-only;
    /// `Hold` needs no argv (discard-only, timeout unused).
    pub fn validate(&self, ctx: &str) -> Result<()> {
        match self.mode {
            ReviewMode::Off => Ok(()),
            ReviewMode::Hold => {
                if !matches!(self.on_reject, RejectionPolicy::Discard) {
                    bail!("{ctx}: review on_reject only supports \"discard\" in this release");
                }
                Ok(())
            }
            ReviewMode::Script => {
                if self.argv.is_empty() || self.argv[0].trim().is_empty() {
                    bail!("{ctx}: review mode=script requires non-empty argv");
                }
                if !matches!(self.on_reject, RejectionPolicy::Discard) {
                    bail!("{ctx}: review on_reject only supports \"discard\" in this release");
                }
                if self.timeout_ms == 0 {
                    bail!("{ctx}: review timeout_ms must be > 0");
                }
                Ok(())
            }
        }
    }
}

/// Run `argv` with review env vars. Exit 0 → Approve; non-zero → Reject.
/// Spawn failure and timeout are hard errors (fail closed).
pub fn run_script(
    argv: &[String],
    req: &ReviewRequest,
    timeout: Duration,
) -> Result<ReviewDecision> {
    if argv.is_empty() {
        bail!("empty review argv");
    }
    let mut cmd = Command::new(&argv[0]);
    if argv.len() > 1 {
        cmd.args(&argv[1..]);
    }
    cmd.env("DWG_ZONE", &req.zone)
        .env("DWG_STAGE", req.stage.as_str())
        .env("DWG_ZONEFILE", req.zonefile.as_os_str())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(s) = req.serial {
        cmd.env("DWG_SERIAL", s.to_string());
    } else {
        cmd.env_remove("DWG_SERIAL");
    }

    // ETXTBSY (26): binary still open for write (freshly written test scripts
    // under parallel cargo test). Retry briefly; other spawn errors fail closed.
    let mut child = {
        let mut last = None;
        let mut kid = None;
        for attempt in 0..20u32 {
            match cmd.spawn() {
                Ok(c) => {
                    kid = Some(c);
                    break;
                }
                Err(e) if e.raw_os_error() == Some(26) && attempt + 1 < 20 => {
                    std::thread::sleep(Duration::from_millis(5 + u64::from(attempt) * 5));
                    last = Some(e);
                }
                Err(e) => {
                    return Err(e).with_context(|| format!("spawn review {}", argv[0]));
                }
            }
        }
        kid.ok_or_else(|| {
            anyhow::Error::new(last.expect("ETXTBSY retries exhausted"))
                .context(format!("spawn review {}", argv[0]))
        })?
    };

    let status = wait_with_timeout(&mut child, timeout)
        .with_context(|| format!("waiting for review {}", argv[0]))?;

    let mut stdout = String::new();
    let mut stderr = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout);
    }
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    for line in stdout.lines() {
        eprintln!("review[{}]: {line}", req.stage.as_str());
    }
    for line in stderr.lines() {
        eprintln!("review[{}] stderr: {line}", req.stage.as_str());
    }

    if status.success() {
        Ok(ReviewDecision::Approve)
    } else {
        Ok(ReviewDecision::Reject)
    }
}

fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Result<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        match child.try_wait().context("try_wait review")? {
            Some(status) => return Ok(status),
            None => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("review timed out after {}s", timeout.as_secs().max(1));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Convenience: run review or no-op when argv is empty/`None`.
pub fn maybe_run(
    argv: Option<&[String]>,
    req: &ReviewRequest,
    timeout: Duration,
) -> Result<ReviewDecision> {
    match argv {
        None | Some([]) => Ok(ReviewDecision::Approve),
        Some(a) => run_script(a, req, timeout),
    }
}

/// Format one signed RR as a presentation line (RFC 1035 / RRSIG-aware).
pub fn presentation_line_for_rr(rr: &crate::inline::view::WireRr) -> Result<String> {
    use crate::output::write_presentation_rr;
    use crate::rr::types::T_RRSIG;
    use crate::sign::rrsig::rrsig_to_presentation;

    // RRSIG needs the dedicated formatter (signer name + times); generic
    // write_presentation_rr deliberately refuses TYPE 46.
    if rr.rtype == T_RRSIG {
        rrsig_to_presentation(&rr.owner, rr.ttl, &rr.rdata)
    } else {
        write_presentation_rr(&rr.owner, rr.ttl, rr.rtype, &rr.rdata)
    }
}

/// Stream a presentation dump of signed RRs to any [`Write`].
pub fn write_signed_zonefile(
    store: &dyn crate::inline::store::ZoneStore,
    denial: crate::inline::state::DenialMode,
    nsec3: Option<&crate::denial::nsec3::Nsec3Params>,
    out: &mut dyn std::io::Write,
) -> Result<()> {
    use crate::inline::view::for_each_signed_rr;

    for_each_signed_rr(store, denial, nsec3, &mut |rr| {
        let line = presentation_line_for_rr(&rr)?;
        writeln!(out, "{line}")?;
        Ok(true)
    })?;
    out.flush()?;
    Ok(())
}

/// Write a presentation dump of signed RRs for review scripts.
pub fn dump_signed_zonefile(
    store: &dyn crate::inline::store::ZoneStore,
    denial: crate::inline::state::DenialMode,
    nsec3: Option<&crate::denial::nsec3::Nsec3Params>,
    path: &Path,
) -> Result<()> {
    use std::fs::File;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating review dump dir {}", parent.display()))?;
    }
    let mut f =
        File::create(path).with_context(|| format!("creating review dump {}", path.display()))?;
    write_signed_zonefile(store, denial, nsec3, &mut f)
}

/// Replace `dst` contents with a deep copy of `src` (rollback after rejected review).
pub fn restore_store_from_memory(
    dst: &mut dyn crate::inline::store::ZoneStore,
    src: &crate::inline::store::MemoryStore,
) -> Result<()> {
    use crate::inline::store::ZoneStore;

    dst.begin_write()?;
    match (|| -> Result<()> {
        dst.clear_all()?;
        for (k, v) in src.iter_data()? {
            dst.insert_data(k, v)?;
        }
        for (k, v) in src.iter_nsecs()? {
            dst.insert_nsec(k, v)?;
        }
        for (h, v) in src.iter_nsec3s()? {
            dst.insert_nsec3(h, v)?;
        }
        for ((k, rtype), sigs) in src.iter_rrsigs()? {
            dst.insert_rrsigs(k, rtype, sigs)?;
        }
        dst.set_soa_serial(src.soa_serial()?)?;
        dst.set_unsigned_soa_serial(src.unsigned_soa_serial()?)?;
        Ok(())
    })() {
        Ok(()) => dst.commit_write(),
        Err(e) => {
            dst.abort_write();
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_exec(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        // Close + sync before chmod/exec so parallel tests do not hit ETXTBSY.
        {
            use std::io::Write;
            let mut f = fs::File::create(&p).unwrap();
            f.write_all(body.as_bytes()).unwrap();
            f.sync_all().unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
        p
    }

    #[test]
    fn approve_on_exit_zero() {
        let dir = tempfile::tempdir().unwrap();
        let zonefile = dir.path().join("z");
        fs::write(&zonefile, "ok\n").unwrap();
        let script = write_exec(
            dir.path(),
            "ok.sh",
            "#!/bin/sh\ntest -n \"$DWG_ZONEFILE\" && test -f \"$DWG_ZONEFILE\"\n",
        );
        let d = run_script(
            &[script.to_string_lossy().into_owned()],
            &ReviewRequest {
                zone: "example.com.".into(),
                serial: Some(1),
                stage: ReviewStage::Signed,
                zonefile,
            },
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(d, ReviewDecision::Approve);
    }

    #[test]
    fn reject_on_nonzero() {
        let dir = tempfile::tempdir().unwrap();
        let zonefile = dir.path().join("z");
        fs::write(&zonefile, "x\n").unwrap();
        let script = write_exec(dir.path(), "no.sh", "#!/bin/sh\nexit 2\n");
        let d = run_script(
            &[script.to_string_lossy().into_owned()],
            &ReviewRequest {
                zone: "example.com.".into(),
                serial: None,
                stage: ReviewStage::Unsigned,
                zonefile,
            },
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(d, ReviewDecision::Reject);
    }

    #[test]
    fn timeout_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let zonefile = dir.path().join("z");
        fs::write(&zonefile, "x\n").unwrap();
        let script = write_exec(dir.path(), "slow.sh", "#!/bin/sh\nsleep 30\n");
        let err = run_script(
            &[script.to_string_lossy().into_owned()],
            &ReviewRequest {
                zone: "example.com.".into(),
                serial: Some(1),
                stage: ReviewStage::Signed,
                zonefile,
            },
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("timed out"),
            "unexpected: {err:#}"
        );
    }

    #[test]
    fn missing_binary_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let zonefile = dir.path().join("z");
        fs::write(&zonefile, "x\n").unwrap();
        let err = run_script(
            &[dir.path().join("missing").to_string_lossy().into_owned()],
            &ReviewRequest {
                zone: "example.com.".into(),
                serial: Some(1),
                stage: ReviewStage::Signed,
                zonefile,
            },
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("spawn"), "unexpected: {err:#}");
    }

    #[test]
    fn script_mode_requires_argv() {
        let cfg = ReviewConfig {
            mode: ReviewMode::Script,
            argv: Vec::new(),
            ..Default::default()
        };
        assert!(cfg.validate("test").is_err());
    }
}
