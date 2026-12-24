//! One-shot subprocess smoke of `dwg-dnssec-parent-agent`.
//!
//! Parent-roll E2E drives the in-process library. This test checks that the
//! shipped binary starts, serves `/health`, and rejects the 0.8 pusher flags
//! that moved to parental mode.

use assert_cmd::Command;
use std::net::TcpListener;
use std::process::{Child, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_http_ok(url: &str, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(8);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_millis(400)))
        .build()
        .into();
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("parent-agent exited before /health: {status}");
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("parent-agent /health did not become ready: {url}");
        }
        if let Ok(resp) = agent.get(url).call() {
            if resp.status().as_u16() == 200 {
                return;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn parent_agent_help_exits_zero() {
    Command::cargo_bin("dwg-dnssec-parent-agent")
        .unwrap()
        .arg("--help")
        .assert()
        .success();
}

#[test]
fn parent_agent_pusher_rejects_parental_poll_flags() {
    Command::cargo_bin("dwg-dnssec-parent-agent")
        .unwrap()
        .args([
            "--parent",
            "127.0.0.1:9",
            "--parent-zone",
            "example.",
            "--signer-url",
            "http://127.0.0.1:9",
            "--signer-token",
            "smoke",
            "--cds-poll",
        ])
        .assert()
        .failure();
}

#[test]
fn parent_agent_pusher_serves_health() {
    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    let bin = assert_cmd::cargo::cargo_bin("dwg-dnssec-parent-agent");
    let mut child = std::process::Command::new(bin)
        .args([
            "--mode",
            "pusher",
            "--listen",
            &listen,
            "--parent",
            "127.0.0.1:9",
            "--parent-zone",
            "example.",
            "--child",
            "example.com.",
            "--signer-url",
            "http://127.0.0.1:9",
            "--signer-token",
            "smoke",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_http_ok(&format!("http://{listen}/health"), &mut child);
    let _ = child.kill();
    let _ = child.wait();
}
