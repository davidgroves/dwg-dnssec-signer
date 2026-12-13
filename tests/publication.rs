//! Publication is a single replacement, after all requested checks pass.

use assert_cmd::Command;
use dwg_dnssec_signer::crypto::{keygen::generate_key, load_key_pair, Algorithm};
use std::fs;
use std::path::PathBuf;
use tempfile::{tempdir, TempDir};

const OLD: &[u8] = b"previous zone\n\x00\xff";
const ZONE: &str = "example.com.";

struct Fixture {
    root: TempDir,
    key: PathBuf,
    output: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempdir().unwrap();
        let key = generate_key(ZONE, Algorithm::Ed25519, true, 0, root.path()).unwrap();
        let output = root.path().join("published/signed");
        fs::create_dir(output.parent().unwrap()).unwrap();
        fs::write(&output, OLD).unwrap();
        fs::write(
            root.path().join("zone"),
            "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 60 60 7200 300\n\
             example.com. 3600 IN NS ns.example.com.\n\
             ns.example.com. 3600 IN A 192.0.2.1\n",
        )
        .unwrap();
        Self { root, key, output }
    }

    fn command(&self, op: &str) -> Command {
        let mut cmd = assert_cmd::cargo::cargo_bin_cmd!("dwg-dnssec-signer");
        cmd.current_dir(self.root.path()).args([
            op,
            "--zone",
            ZONE,
            "--threads",
            "1",
            "--memory-limit",
            "64M",
        ]);
        if op == "sign" {
            cmd.args(["--quiet", "--input", "zone", "--key"])
                .arg(&self.key)
                .arg("--output")
                .arg(&self.output);
        } else {
            cmd.arg("--input").arg(&self.output);
        }
        cmd
    }

    fn unchanged(&self) {
        assert_eq!(fs::read(&self.output).unwrap(), OLD);
        assert_eq!(
            fs::read_dir(self.output.parent().unwrap()).unwrap().count(),
            1
        );
    }
}

#[test]
fn failed_staged_verification_preserves_previous_output() {
    let f = Fixture::new();
    let other = Fixture::new();
    let wrong = load_key_pair(&other.key).unwrap().key_file;
    for explicit in [false, true] {
        let mut cmd = f.command("sign");
        if explicit {
            cmd.arg("--verify-after");
        }
        let result = cmd.arg("--trust-anchor").arg(&wrong).assert().failure();
        let err = String::from_utf8_lossy(&result.get_output().stderr);
        assert!(err.contains("verifying staged output"), "{err}");
        assert!(
            err.contains("no apex DNSKEY matches the trust anchor"),
            "{err}"
        );
        assert!(!err.contains("verify-after: ok"));
        f.unchanged();
    }
}

#[test]
fn publication_uses_signing_clock_and_reports_final_path() {
    let f = Fixture::new();
    let anchor = load_key_pair(&f.key).unwrap().key_file;
    // A verifier using its own wall clock would reject these future signatures.
    let now = (time::OffsetDateTime::now_utc().unix_timestamp() + 86400).to_string();
    let result = f
        .command("sign")
        .args(["--now", &now, "--verify-after", "--stats"])
        .assert()
        .success();
    let err = String::from_utf8_lossy(&result.get_output().stderr);
    assert!(
        err.contains("local consistency (unanchored), publication coverage"),
        "{err}"
    );
    assert!(
        err.contains(&format!("output       = \"{}\"", f.output.display())),
        "{err}"
    );
    assert!(!err.contains(".dwg-signed-"), "{err}");
    f.command("verify").assert().failure();
    f.command("verify")
        .args(["--now", &now, "--publication", "--trust-anchor"])
        .arg(anchor)
        .assert()
        .success();
}

#[test]
fn signing_error_preserves_previous_output_without_full_verification() {
    let f = Fixture::new();
    fs::write(
        f.root.path().join("zone"),
        "example.com. 300 IN A 192.0.2.1\n",
    )
    .unwrap();
    f.command("sign").assert().failure();
    f.unchanged();
}

#[cfg(target_os = "linux")]
#[test]
fn unsupported_direct_scratch_preserves_previous_output() {
    let Ok(tmp) = tempfile::tempdir_in("/dev/shm") else {
        return;
    };
    if rustix::fs::statfs(tmp.path()).unwrap().f_type as u32 != 0x0102_1994 {
        return; // only exercise this on tmpfs
    }
    let f = Fixture::new();
    for action in ["sign", "verify"] {
        let result = f
            .command(action)
            .args(["--direct-io", "--tmpdir"])
            .arg(tmp.path())
            .assert()
            .failure();
        let stderr = String::from_utf8_lossy(&result.get_output().stderr);
        assert!(
            stderr.contains("O_DIRECT") && stderr.contains("unsupported"),
            "{stderr}"
        );
        f.unchanged();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn failed_sort_worker_preserves_previous_output() {
    let f = Fixture::new();
    let path = f.root.path().join("zone");
    let mut zone = fs::read_to_string(&path).unwrap();
    zone.push_str("$GENERATE 1-20000 node$ 60 IN A 192.0.2.1\n");
    fs::write(path, zone).unwrap();
    // Restrict only the child. The first compressed spill must fail
    // before any data is handed to the merge or staging writer.
    let result = Command::new("bash")
        .current_dir(f.root.path())
        .args([
            "-c",
            "trap '' XFSZ; ulimit -f 1 && exec \"$@\"",
            "sign-test",
        ])
        .arg(f.command("sign").get_program())
        .args([
            "sign",
            "--zone",
            ZONE,
            "--input",
            "zone",
            "--threads",
            "1",
            "--memory-limit",
            "8M",
            "--quiet",
            "--key",
        ])
        .arg(&f.key)
        .arg("--output")
        .arg(&f.output)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&result.get_output().stderr);
    let efbig = rustix::io::Errno::FBIG.raw_os_error();
    assert!(
        stderr.contains("writing spill") && stderr.contains(&format!("os error {efbig}")),
        "{stderr}"
    );
    f.unchanged();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn write_error_preserves_previous_output() {
    let f = Fixture::new();
    // Keep the separate body and chain below the limit while forcing the
    // final combined file to exceed it, regardless of signature text length.
    let input = f.root.path().join("zone");
    let mut zone = fs::read_to_string(&input).unwrap();
    for n in 1..=20 {
        zone.push_str(&format!("host{n}.example.com. 3600 IN A 192.0.2.{n}\n"));
    }
    fs::write(input, zone).unwrap();
    let mut sign = f.command("sign");
    sign.args(["--order", "canonical"]).assert().success();
    let blocks = (fs::metadata(&f.output).unwrap().len() - 1) / 1024;
    fs::write(&f.output, OLD).unwrap();
    // Ignore SIGXFSZ so write returns EFBIG and the error path executes.
    let result = Command::new("bash")
        .current_dir(f.root.path())
        .args(["-c", "trap '' XFSZ; ulimit -f \"$0\" && exec \"$@\""])
        .arg(blocks.to_string())
        .arg(sign.get_program())
        .args(sign.get_args())
        .assert()
        .failure();
    let err = String::from_utf8_lossy(&result.get_output().stderr);
    let efbig = rustix::io::Errno::FBIG.raw_os_error();
    assert!(err.contains(&format!("os error {efbig}")), "{err}");
    f.unchanged();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn spill_merge_respects_reduced_descriptor_limit() {
    use dwg_dnssec_signer::name::encode_sort_key;
    use dwg_dnssec_signer::rr::OwnerBlock;
    use dwg_dnssec_signer::sort::{MergedBlockIter, SpillRun};
    use rustix::process::{getrlimit, setrlimit, Resource};

    // Isolate the process-wide soft limit from the other publication tests.
    const CHILD: &str = "DWG_TEST_LOW_NOFILE";
    if std::env::var_os(CHILD).is_none() {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "spill_merge_respects_reduced_descriptor_limit"])
            .env(CHILD, "1")
            .assert()
            .success();
        return;
    }
    let root = tempdir().unwrap();
    let mut paths = Vec::new();
    for n in 1..=20 {
        let path = root.path().join(format!("run-{n}"));
        let mut block = OwnerBlock::new(encode_sort_key(ZONE, ZONE).unwrap(), ZONE.to_owned());
        block.push(1, 300, vec![192, 0, 2, n]);
        SpillRun::write(&path, &[block], false).unwrap();
        paths.push(path);
    }

    let mut limit = getrlimit(Resource::Nofile);
    limit.current = Some(32);
    setrlimit(Resource::Nofile, limit).unwrap();
    // Leave at most nine slots. Guessing eight open descriptors would
    // attempt sixteen simultaneous readers instead of doing more passes.
    let _held: Vec<_> = (0..20)
        .map(|_| fs::File::open("/dev/null").unwrap())
        .collect();
    let mut merged = MergedBlockIter::from_runs(paths).unwrap();
    assert_eq!(merged.next().unwrap().unwrap().records.len(), 20);
    assert!(merged.next().is_none());
}

#[cfg(unix)]
#[test]
fn replacement_preserves_permissions_and_does_not_truncate_old_inode() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new();
    let old = f.root.path().join("old");
    fs::rename(&f.output, &old).unwrap();
    symlink(&old, &f.output).unwrap();
    f.command("sign").assert().failure();
    assert!(f.output.is_symlink());
    f.unchanged();
    fs::remove_file(&f.output).unwrap();
    fs::hard_link(&old, &f.output).unwrap();
    fs::set_permissions(&old, fs::Permissions::from_mode(0o440)).unwrap();
    f.command("sign").assert().failure();
    f.unchanged();
    fs::set_permissions(&old, fs::Permissions::from_mode(0o640)).unwrap();
    let result = f.command("sign").assert().success();
    assert!(!String::from_utf8_lossy(&result.get_output().stderr).contains("verify details:"));
    assert_eq!(fs::read(old).unwrap(), OLD);
    assert_eq!(
        fs::metadata(&f.output).unwrap().permissions().mode() & 0o777,
        0o640
    );
    f.command("verify").assert().success();
}

#[test]
fn cleanup_cannot_remove_output_or_trust_anchor() {
    let f = Fixture::new();
    for op in ["sign", "verify"] {
        f.command(op)
            .args(["--tmpdir", "published", "--start-clean"])
            .assert()
            .failure();
        f.unchanged();
        let scratch = f.root.path().join("spill");
        fs::create_dir_all(&scratch).unwrap();
        let anchor = scratch.join("approved");
        fs::write(&anchor, OLD).unwrap();
        f.command(op)
            .args(["--tmpdir", "spill", "--start-clean", "--trust-anchor"])
            .arg(&anchor)
            .assert()
            .failure();
        assert_eq!(fs::read(anchor).unwrap(), OLD);
        f.unchanged();
    }
}

#[test]
fn cleanup_refuses_case_alias_before_removing_output() {
    let f = Fixture::new();
    if !f.root.path().join("PUBLISHED").is_dir() {
        return; // Case-sensitive test volume.
    }
    for op in ["sign", "verify"] {
        let result = f
            .command(op)
            .args(["--tmpdir", "PUBLISHED", "--start-clean"])
            .assert()
            .failure();
        let err = String::from_utf8_lossy(&result.get_output().stderr);
        assert!(err.contains("overlaps --tmpdir"), "{err}");
        f.unchanged();
    }

    // Neither spelling exists at preflight. If signing succeeds, scratch
    // cleanup would silently remove the newly published zone.
    let mut f = Fixture::new();
    f.output = f.root.path().join("future/signed");
    let result = f
        .command("sign")
        .args(["--tmpdir", "FUTURE"])
        .assert()
        .failure();
    let err = String::from_utf8_lossy(&result.get_output().stderr);
    assert!(err.contains("overlaps --tmpdir"), "{err}");
}

#[cfg(unix)]
#[test]
fn cleanup_checks_both_files_of_explicit_key_pairs() {
    let f = Fixture::new();
    let pair = load_key_pair(&f.key).unwrap();
    let scratch = f.root.path().join("spill");
    fs::create_dir(&scratch).unwrap();
    for file in [pair.key_file, pair.private_file] {
        let actual = scratch.join("target");
        fs::rename(&file, &actual).unwrap();
        std::os::unix::fs::symlink(&actual, &file).unwrap();
        f.command("sign")
            .args(["--tmpdir", "spill", "--start-clean"])
            .assert()
            .failure();
        assert!(actual.is_file());
        f.unchanged();
        fs::rename(actual, file).unwrap();
    }
}
