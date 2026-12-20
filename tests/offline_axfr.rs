//! Offline `sign --axfr-from`: stream a local TCP AXFR into the signer.

use assert_cmd::Command;
use base64::Engine;
use dwg_dnssec_signer::crypto::{keygen::generate_key, Algorithm};
use dwg_dnssec_signer::inline::dnsmsg::{
    build_error, build_response, parse_message, Question, CLASS_IN, OPCODE_QUERY, QTYPE_AXFR,
    RCODE_NOERROR, RCODE_REFUSED,
};
use dwg_dnssec_signer::inline::tsig::{
    sign_response, verify_inbound, TsigAlgorithm, TsigKey, TsigKeyStore, VerifyOutcome,
};
use dwg_dnssec_signer::inline::view::WireRr;
use dwg_dnssec_signer::name::wire::to_wire_name;
use dwg_dnssec_signer::rr::types::{T_A, T_NS, T_SOA};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tempfile::tempdir;

const ZONE: &str = "example.com.";
const TSIG_NAME: &str = "transfer-key.";
const TSIG_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

fn tsig_secret_b64() -> String {
    base64::engine::general_purpose::STANDARD.encode(TSIG_SECRET)
}

fn tsig_key() -> TsigKey {
    TsigKey::new(TSIG_NAME, TsigAlgorithm::HmacSha256, TSIG_SECRET.to_vec())
}

fn soa_rdata() -> Vec<u8> {
    let mut r = to_wire_name("ns.example.com.").unwrap();
    r.extend(to_wire_name("admin.example.com.").unwrap());
    r.extend_from_slice(&1u32.to_be_bytes());
    r.extend_from_slice(&7200u32.to_be_bytes());
    r.extend_from_slice(&3600u32.to_be_bytes());
    r.extend_from_slice(&1_209_600u32.to_be_bytes());
    r.extend_from_slice(&3600u32.to_be_bytes());
    r
}

fn unsigned_zone() -> Vec<WireRr> {
    let soa = WireRr {
        owner: ZONE.into(),
        rtype: T_SOA,
        ttl: 3600,
        rdata: soa_rdata(),
    };
    vec![
        soa.clone(),
        WireRr {
            owner: ZONE.into(),
            rtype: T_NS,
            ttl: 3600,
            rdata: to_wire_name("ns.example.com.").unwrap(),
        },
        WireRr {
            owner: "ns.example.com.".into(),
            rtype: T_A,
            ttl: 3600,
            rdata: vec![192, 0, 2, 1],
        },
        WireRr {
            owner: "www.example.com.".into(),
            rtype: T_A,
            ttl: 3600,
            rdata: vec![192, 0, 2, 2],
        },
        soa,
    ]
}

#[derive(Clone, Copy)]
enum ServerMode {
    Ok,
    Tsig,
    Refused,
    Truncate,
    DropAfterFirst,
}

struct AxfrServer {
    addr: String,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl AxfrServer {
    fn start(mode: ServerMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_client(stream, mode);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for AxfrServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(&self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn read_msg(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut lenb = [0u8; 2];
    stream.read_exact(&mut lenb)?;
    let mut buf = vec![0u8; u16::from_be_bytes(lenb) as usize];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_msg(stream: &mut TcpStream, msg: &[u8]) -> std::io::Result<()> {
    stream.write_all(&(msg.len() as u16).to_be_bytes())?;
    stream.write_all(msg)?;
    stream.flush()
}

fn handle_client(mut stream: TcpStream, mode: ServerMode) -> anyhow::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let query = read_msg(&mut stream)?;
    if matches!(mode, ServerMode::Truncate) {
        stream.write_all(&[0x00, 0x20])?;
        stream.write_all(&[0u8; 4])?;
        return Ok(());
    }
    let parsed = parse_message(&query)?;
    let q = parsed.questions.first().cloned().unwrap_or(Question {
        name: ZONE.into(),
        qtype: QTYPE_AXFR,
        qclass: CLASS_IN,
    });
    if matches!(mode, ServerMode::Refused) {
        let msg = build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(&q))?;
        write_msg(&mut stream, &msg)?;
        return Ok(());
    }

    let tsig_ctx = if matches!(mode, ServerMode::Tsig) {
        let mut store = TsigKeyStore::new();
        store.insert(tsig_key());
        let (_, outcome) = verify_inbound(&query, &store, true)?;
        match outcome {
            VerifyOutcome::Signed(ctx) => Some(ctx),
            _ => {
                let msg = build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(&q))?;
                write_msg(&mut stream, &msg)?;
                return Ok(());
            }
        }
    } else {
        None
    };

    let records = unsigned_zone();
    // Two messages so TSIG continuation / BIND gaps can be exercised.
    let (first, rest) = records.split_at(3);
    let msg1 = build_response(parsed.id, OPCODE_QUERY, RCODE_NOERROR, Some(&q), first)?;
    let msg2 = build_response(parsed.id, OPCODE_QUERY, RCODE_NOERROR, Some(&q), rest)?;

    if matches!(mode, ServerMode::DropAfterFirst) {
        if let Some(ctx) = tsig_ctx.as_ref() {
            let (signed, _) = sign_response(msg1, ctx, &ctx.request_mac, false)?;
            write_msg(&mut stream, &signed)?;
        } else {
            write_msg(&mut stream, &msg1)?;
        }
        return Ok(());
    }

    if let Some(ctx) = tsig_ctx.as_ref() {
        let (s1, mac1) = sign_response(msg1, ctx, &ctx.request_mac, false)?;
        write_msg(&mut stream, &s1)?;
        let (s2, _) = sign_response(msg2, ctx, &mac1, true)?;
        write_msg(&mut stream, &s2)?;
    } else {
        write_msg(&mut stream, &msg1)?;
        write_msg(&mut stream, &msg2)?;
    }
    Ok(())
}

fn handle_bind_gaps(mut stream: TcpStream) -> anyhow::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let query = read_msg(&mut stream)?;
    let parsed = parse_message(&query)?;
    let q = parsed.questions[0].clone();
    let mut store = TsigKeyStore::new();
    store.insert(tsig_key());
    let (_, outcome) = verify_inbound(&query, &store, true)?;
    let VerifyOutcome::Signed(ctx) = outcome else {
        anyhow::bail!("expected TSIG");
    };
    let records = unsigned_zone();
    let msg1 = build_response(
        parsed.id,
        OPCODE_QUERY,
        RCODE_NOERROR,
        Some(&q),
        &records[..2],
    )?;
    let msg2 = build_response(
        parsed.id,
        OPCODE_QUERY,
        RCODE_NOERROR,
        Some(&q),
        &records[2..4],
    )?;
    let msg3 = build_response(
        parsed.id,
        OPCODE_QUERY,
        RCODE_NOERROR,
        Some(&q),
        &records[4..],
    )?;
    let (s1, mac1) = sign_response(msg1, &ctx, &ctx.request_mac, false)?;
    write_msg(&mut stream, &s1)?;
    write_msg(&mut stream, &msg2)?; // unsigned intermediate
    let (s3, _) = sign_response(msg3, &ctx, &mac1, true)?;
    write_msg(&mut stream, &s3)?;
    Ok(())
}

struct BindGapServer {
    addr: String,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl BindGapServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_bind_gaps(stream);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for BindGapServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(&self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn keygen(dir: &Path) {
    generate_key(ZONE, Algorithm::Ecdsap256sha256, true, 0, dir).unwrap();
}

fn sign_axfr(addr: &str, keys: &Path, out: &Path, extra: &[&str]) -> assert_cmd::assert::Assert {
    let tmp = out.parent().unwrap().join("tmp");
    let mut cmd = Command::cargo_bin("dwg-dnssec-signer").unwrap();
    cmd.args([
        "sign",
        "--zone",
        ZONE,
        "--axfr-from",
        addr,
        "--denial",
        "nsec",
        "--memory-limit",
        "64M",
        "--quiet",
    ])
    .arg("--output")
    .arg(out)
    .arg("--key-dir")
    .arg(keys)
    .arg("--tmpdir")
    .arg(&tmp)
    .args(extra);
    cmd.assert()
}

#[test]
fn axfr_from_signs_unsigned_zone() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys);
    let server = AxfrServer::start(ServerMode::Ok);
    let out = dir.path().join("signed.zone");
    sign_axfr(&server.addr, &keys, &out, &[]).success();
    let text = fs::read_to_string(&out).unwrap();
    assert!(text.contains("www.example.com."), "{text}");
    assert!(text.contains("RRSIG"), "{text}");
}

#[test]
fn axfr_from_tsig_file_and_argv() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys);
    let server = AxfrServer::start(ServerMode::Tsig);
    let tsig_path = dir.path().join("transfer.key");
    fs::write(
        &tsig_path,
        format!(
            "# lab\nkey \"transfer-key\" {{\n    algorithm hmac-sha256;\n    secret \"{}\";\n}};\n",
            tsig_secret_b64()
        ),
    )
    .unwrap();
    let out = dir.path().join("signed-file.zone");
    sign_axfr(
        &server.addr,
        &keys,
        &out,
        &["--tsig-file", tsig_path.to_str().unwrap()],
    )
    .success();

    let out2 = dir.path().join("signed-argv.zone");
    sign_axfr(
        &server.addr,
        &keys,
        &out2,
        &[
            "--tsig-algo",
            "hmac-sha256",
            "--tsig-name",
            "transfer-key",
            "--tsig-value",
            &tsig_secret_b64(),
        ],
    )
    .success();
}

#[test]
fn axfr_bind_style_tsig_gap_is_accepted() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys);
    let server = BindGapServer::start();
    let out = dir.path().join("signed.zone");
    sign_axfr(
        &server.addr,
        &keys,
        &out,
        &[
            "--tsig-algo",
            "hmac-sha256.",
            "--tsig-name",
            "transfer-key",
            "--tsig-value",
            &tsig_secret_b64(),
        ],
    )
    .success();
}

#[test]
fn axfr_wrong_tsig_does_not_publish() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys);
    let server = AxfrServer::start(ServerMode::Tsig);
    let out = dir.path().join("signed.zone");
    sign_axfr(
        &server.addr,
        &keys,
        &out,
        &[
            "--tsig-algo",
            "hmac-sha256",
            "--tsig-name",
            "transfer-key",
            "--tsig-value",
            "d3Jvbmctc2VjcmV0LXdyb25nLXNlY3JldCEhISE=",
        ],
    )
    .failure();
    assert!(!out.exists());
}

#[test]
fn axfr_refused_truncated_and_connect_fail() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys);

    let refused = AxfrServer::start(ServerMode::Refused);
    let out = dir.path().join("refused.zone");
    sign_axfr(&refused.addr, &keys, &out, &[]).failure();
    assert!(!out.exists());

    let trunc = AxfrServer::start(ServerMode::Truncate);
    let out = dir.path().join("trunc.zone");
    sign_axfr(&trunc.addr, &keys, &out, &[]).failure();
    assert!(!out.exists());

    let drop = AxfrServer::start(ServerMode::DropAfterFirst);
    let out = dir.path().join("drop.zone");
    sign_axfr(&drop.addr, &keys, &out, &[]).failure();
    assert!(!out.exists());

    let out = dir.path().join("noconnect.zone");
    sign_axfr("127.0.0.1:1", &keys, &out, &[]).failure();
    assert!(!out.exists());
}

#[test]
fn sign_help_prefers_tsig_file() {
    let output = Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args(["sign", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--axfr-from"), "{stdout}");
    assert!(stdout.contains("--tsig-file"), "{stdout}");
    assert!(stdout.contains("preferred"), "{stdout}");
    assert!(
        !stdout.contains("--tsig-algo"),
        "discouraged TSIG argv flags should be hidden from --help: {stdout}"
    );
}
