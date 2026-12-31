//! Input fidelity, independent of signing keys, clock and generated DNSSEC data.

use anyhow::{bail, Result};
use dwg_dnssec_signer::mem::MemoryBudget;
use dwg_dnssec_signer::rr::types::*;
use dwg_dnssec_signer::zonefile::{
    fastpath, ParseSortParts, ParsedRecord, ZoneReader, ZoneReaderConfig,
};
use std::fs;
use std::process::Command;
use std::sync::Arc;
use tempfile::tempdir;

const ZONE: &str = r#"$TTL 1h30m
@ IN SOA ns admin ( ; ) " ignore
1 ; serial
2h 15m 1w 5m )
  IN NS ns
ns 60 A 192.0.2.3
123 IN 30 A 192.0.2.4
  TXT ( "x;()" ; skip ( "
          "y\";" )
A IN AAAA 2001:db8::1
IN IN A 192.0.2.5
$ORIGIN sub
srv.example. 6 SRV 1 2 443 target
alias.example. 9 CNAME Target
@ MX 5 mail
$GENERATE 1-3 h$ 5m A 192.0.2.$
"#;

fn reader(chunk_size: usize) -> ZoneReader {
    ZoneReader::new(ZoneReaderConfig {
        apex: "example.".into(),
        threads: 4,
        chunk_size,
        keep_dnssec: false,
    })
}

type Normalized = (String, u32, RrType, Vec<u8>);

fn normalized(records: Vec<ParsedRecord>) -> Vec<Normalized> {
    let mut result: Vec<_> = records
        .into_iter()
        .map(|r| {
            assert!(!r.strip);
            (r.owner, r.ttl, r.rtype, r.rdata)
        })
        .collect();
    result.sort();
    result
}

fn expected() -> Vec<Normalized> {
    let mut soa = b"\x02ns\x07example\0\x05admin\x07example\0".to_vec();
    for n in [1u32, 7200, 900, 604800, 300] {
        soa.extend(n.to_be_bytes());
    }
    let mut result: Vec<Normalized> = vec![
        ("example.".into(), 5400, T_SOA, soa),
        (
            "example.".into(),
            5400,
            T_NS,
            b"\x02ns\x07example\0".to_vec(),
        ),
        ("ns.example.".into(), 60, T_A, vec![192, 0, 2, 3]),
        ("123.example.".into(), 30, T_A, vec![192, 0, 2, 4]),
        (
            "123.example.".into(),
            5400,
            T_TXT,
            b"\x04x;()\x03y\";".to_vec(),
        ),
        (
            "a.example.".into(),
            5400,
            T_AAAA,
            hex::decode("20010db8000000000000000000000001").unwrap(),
        ),
        ("in.example.".into(), 5400, T_A, vec![192, 0, 2, 5]),
        (
            "srv.example.".into(),
            6,
            T_SRV,
            b"\0\x01\0\x02\x01\xbb\x06target\x03sub\x07example\0".to_vec(),
        ),
        (
            "alias.example.".into(),
            9,
            T_CNAME,
            b"\x06target\x03sub\x07example\0".to_vec(),
        ),
        (
            "sub.example.".into(),
            5400,
            T_MX,
            b"\0\x05\x04mail\x03sub\x07example\0".to_vec(),
        ),
    ];
    for n in 1..=3 {
        result.push((format!("h{n}.sub.example."), 300, T_A, vec![192, 0, 2, n]));
    }
    result.sort();
    result
}

#[test]
fn master_file_semantics_do_not_depend_on_read_boundaries() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("zone");
    for text in [ZONE.to_owned(), ZONE.trim_end().replace('\n', "\r\n")] {
        fs::write(&path, text)?;
        for size in [1, 7, 32, 65536] {
            assert_eq!(
                normalized(reader(size).parse_file(&path)?),
                expected(),
                "chunk {size}"
            );
        }
    }
    Ok(())
}

#[test]
fn presentation_svcb_https_naptr_parse() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("zone");
    fs::write(
        &path,
        "\
$ORIGIN example.
$TTL 3600
@ IN SOA ns admin 1 7200 3600 1209600 3600
@ IN NS ns
svc IN SVCB 1 Svc.EXAMPLE.COM. alpn=h2 port=443
www IN HTTPS 1 .
naptr IN NAPTR 100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:info@example.com!\" .
",
    )?;
    let recs = reader(32).parse_file(&path)?;
    let types: Vec<_> = recs.iter().map(|r| (r.owner.as_str(), r.rtype)).collect();
    assert!(types.contains(&("svc.example.", T_SVCB)));
    assert!(types.contains(&("www.example.", T_HTTPS)));
    assert!(types.contains(&("naptr.example.", T_NAPTR)));
    let svcb = recs.iter().find(|r| r.rtype == T_SVCB).unwrap();
    let text = dwg_dnssec_signer::rr::svcb::to_presentation(&svcb.rdata)?;
    assert!(text.contains("svc.example.com."), "{text}");
    Ok(())
}

#[test]
fn signed_fixture_preserves_every_original_record() -> Result<()> {
    use dwg_dnssec_signer::crypto::{keygen::generate_key, Algorithm};
    let dir = tempdir()?;
    let input = dir.path().join("master");
    let output = dir.path().join("signed");
    fs::write(&input, ZONE)?;
    let key = generate_key("example.", Algorithm::Ed25519, true, 0, dir.path())?;
    for denial in ["nsec", "nsec3"] {
        assert_cmd::cargo::cargo_bin_cmd!("dwg-dnssec-signer")
            .args([
                "sign",
                "--zone",
                "example.",
                "--denial",
                denial,
                "--threads",
                "4",
                "--memory-limit",
                "64M",
                "--verify-after",
                "--quiet",
            ])
            .arg("--key")
            .arg(&key)
            .arg("--input")
            .arg(&input)
            .arg("--output")
            .arg(&output)
            .assert()
            .success();
        // The input reader strips generated denial and signature records.
        // This fixture has no keys of its own and no occluded names.
        let mut records = reader(7).parse_file(&output)?;
        assert_eq!(records.iter().filter(|r| r.rtype == T_DNSKEY).count(), 1);
        records.retain(|r| r.rtype != T_DNSKEY);
        assert_eq!(normalized(records), expected(), "{denial}");
    }
    Ok(())
}

#[test]
fn bind_normalizes_the_fixture_to_the_same_records_when_available() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("zone");
    fs::write(&path, ZONE)?;
    let output = match Command::new("named-compilezone")
        .args(["-q", "-i", "none", "-o", "-", "example."])
        .arg(&path)
        .output()
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let compiled = dir.path().join("compiled");
    fs::write(&compiled, output.stdout)?;
    assert_eq!(normalized(reader(4096).parse_file(&compiled)?), expected());
    Ok(())
}

#[test]
fn nested_includes_restore_owner_and_origin_but_carry_ttls() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("zone");
    fs::create_dir(dir.path().join("child"))?;
    fs::write(
        &path,
        "p.example. 40 IN A 192.0.2.1\n$INCLUDE \"child/one two\" sub\n\tAAAA ::1\nq NS ns\n",
    )?;
    fs::write(
        dir.path().join("child/one two"),
        "  TXT inherited\n$ORIGIN deep\n$INCLUDE two\nr NS ns\n",
    )?;
    fs::write(
        dir.path().join("child/two"),
        "$TTL 5m\nn IN 7 A 192.0.2.2\n",
    )?;
    let records = reader(2).parse_file(&path)?;
    let owners: Vec<_> = records.iter().map(|r| (r.owner.as_str(), r.ttl)).collect();
    assert_eq!(
        owners,
        [
            ("p.example.", 40),
            ("p.example.", 40),
            ("n.deep.sub.example.", 7),
            ("r.deep.sub.example.", 300),
            ("p.example.", 300),
            ("q.example.", 300),
        ]
    );
    assert_eq!(records[3].rdata, b"\x02ns\x04deep\x03sub\x07example\0");
    assert_eq!(records[5].rdata, b"\x02ns\x07example\0");
    Ok(())
}

#[test]
fn legacy_ttl_and_owner_state_survive_stripping_and_generation() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("zone");
    fs::write(&path, "a.example. 123 IN NSEC b.example. A\n  A 192.0.2.1\n$GENERATE 1-2 h$ 42 NS ns$\n  TXT x\\;y ; ignored\nb.example. IN A 192.0.2.2\n")?;
    let records = reader(4096).parse_file(&path)?;
    assert_eq!(records.len(), 5);
    assert_eq!((&*records[0].owner, records[0].ttl), ("a.example.", 123));
    assert_eq!(records[2].rdata, b"\x03ns2\x07example\0");
    assert_eq!((&*records[3].owner, records[3].ttl), ("a.example.", 42));
    assert_eq!(records[3].rdata, b"\x03x;y");
    assert_eq!(records[4].ttl, 42);
    fs::write(
        &path,
        "@ SOA ns host 1 2 3 4 5m\nns 6 A 192.0.2.1\n  TXT default\n",
    )?;
    let records = reader(1).parse_file(&path)?;
    assert_eq!((records[0].ttl, records[2].ttl), (300, 300));
    Ok(())
}

#[test]
fn stateful_records_never_enter_fast_path() {
    for line in [
        "example. IN A 192.0.2.1",
        " 60 IN A 192.0.2.1",
        "a 30 A 192.0.2.1",
        "example. 10 IN NS ns",
        "example. 10 IN MX 5 mail",
        "example. 10 IN SRV 1 2 3 target",
        "example. 10 IN SOA ns. host 1 2 3 4 5",
        "example. 10 IN SOA ns. host. 1 2h 3 4 5",
    ] {
        assert!(
            fastpath::try_parse_line(line.as_bytes(), "example.").is_none(),
            "{line}"
        );
    }
}

#[test]
fn flat_shards_require_independence_even_beyond_first_probe() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("zone");
    let budget = MemoryBudget::new(256 << 20);
    let read = || {
        reader(2048).parse_to_sort(
            &path,
            &budget,
            dir.path().into(),
            false,
            Arc::new(|_| {}),
            &|_, _| {},
        )
    };
    // Enough distinct owners per shard to exercise parallel spill sorting.
    let mut zone: String = (0..16001)
        .map(|i| format!("a{i}.example. 42 IN A 192.0.2.1\n"))
        .collect();
    zone.push_str("z.example. 42 IN NSEC a.example. A\n");
    fs::write(&path, &zone)?;
    let (count, parts) = read()?;
    assert_eq!(count, 16001);
    assert!(matches!(parts, ParseSortParts::Sharded { .. }));
    assert_eq!(budget.allocated(), 0);
    zone.push_str("b.example. IN A 192.0.2.2\n");
    fs::write(&path, zone)?;
    let (count, parts) = read()?;
    assert_eq!(count, 16002);
    assert!(matches!(parts, ParseSortParts::Single(_)));
    drop(parts);
    assert_eq!(budget.allocated(), 0);
    Ok(())
}

#[test]
fn presorted_cli_bypasses_sort_and_rejects_late_disorder() -> Result<()> {
    use dwg_dnssec_signer::crypto::{keygen::generate_key, Algorithm};
    let dir = tempdir()?;
    let key = generate_key("example.", Algorithm::Ed25519, true, 0, dir.path())?;
    let input = dir.path().join("zone");
    let output = dir.path().join("signed");
    let zone = "$TTL 60\n@ SOA ns admin 1 2 3 4 5\n  NS ns\n$GENERATE 1-2 a$ A 192.0.2.$\na2 A 192.0.2.2\nns A 192.0.2.3\n";
    fs::write(&input, zone)?;
    let clock = time::OffsetDateTime::now_utc().unix_timestamp().to_string();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dwg-dnssec-signer"));
    cmd.args([
        "sign",
        "--zone",
        "example.",
        "--stats",
        "--quiet",
        "--threads",
        "4",
        "--memory-limit",
        "64M",
        "--now",
        &clock,
        "--key",
    ])
    .arg(key)
    .arg("--input")
    .arg(&input)
    .arg("--output")
    .arg(&output);
    let mut expected = None;
    for sorted in ["6", "0"] {
        if sorted == "0" {
            cmd.arg("--presorted");
        }
        let result = cmd.output()?;
        let stderr = String::from_utf8(result.stderr)?;
        assert!(result.status.success(), "{stderr}");
        for (k, v) in [("parsed", "6"), ("sorted", sorted), ("merged", "5")] {
            assert!(
                stderr.lines().any(|l| l.split_whitespace().eq([k, "=", v])),
                "{stderr}"
            );
        }
        let bytes = fs::read(&output)?;
        if let Some(previous) = expected.as_ref() {
            assert_eq!(previous, &bytes);
        }
        expected = Some(bytes);
    }
    fs::write(&input, format!("{zone}a1 A 192.0.2.4\n"))?;
    let result = cmd.output()?;
    assert!(!result.status.success());
    assert!(String::from_utf8(result.stderr)?.contains("--presorted violated"));
    assert_eq!(Some(fs::read(output)?), expected);
    Ok(())
}

#[test]
fn presorted_validates_expansion_coalesces_owners_and_reports_late_errors() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("zone");
    fs::write(&path, "$TTL 5m\na TXT hello\nz NSEC b.example. A\nA A 192.0.2.1\n  A 192.0.2.1\n$GENERATE 1-2 h$ NS ns$\n")?;
    let blocks = reader(3).presorted(&path)?.collect::<Result<Vec<_>>>()?;
    assert_eq!(blocks.len(), 3);
    assert_eq!(blocks[0].owner, "a.example.");
    assert_eq!(blocks[0].records.len(), 2);
    assert_eq!(blocks[0].records[0].rtype, T_A);
    assert_eq!(blocks[2].owner, "h2.example.");
    fs::write(dir.path().join("late"), "a A 192.0.2.2\n")?;
    fs::write(
        &path,
        "$TTL 10\n$GENERATE 1-2 h$ A 192.0.2.$\n$INCLUDE late\n",
    )?;
    let mut stream = reader(1).presorted(&path)?;
    assert_eq!(stream.next().unwrap()?.owner, "h1.example.");
    let error = stream.next().unwrap().unwrap_err();
    assert!(format!("{error:#}").contains("--presorted"));
    assert!(stream.next().is_none());
    fs::write(
        &path,
        "$TTL 10\na A 192.0.2.1\nb A 192.0.2.2\nc TXT ( \"bad\"\n",
    )?;
    let mut stream = reader(64).presorted(&path)?;
    assert_eq!(stream.next().unwrap()?.owner, "a.example.");
    assert!(stream.next().unwrap().is_err());
    assert!(stream.next().is_none());
    Ok(())
}

#[test]
fn generated_records_stream_to_the_sink_and_support_cancellation() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("zone");
    fs::write(&path, "$TTL 60\n$INCLUDE large\n")?;
    fs::write(
        dir.path().join("large"),
        "$GENERATE 1-2000000 h${0,7,d} NS ns$\ninvalid\n",
    )?;
    let error = reader(7)
        .parse_into(&path, &mut |rec| {
            assert_eq!(rec.owner, "h0000001.example.");
            bail!("sink stopped")
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("sink stopped"));
    let mut stream = reader(7).presorted(&path)?;
    assert_eq!(stream.next().unwrap()?.owner, "h0000001.example.");
    drop(stream);
    Ok(())
}

#[test]
fn malformed_records_and_include_cycles_fail_closed() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("zone");
    for line in [
        "  IN 7 A 192.0.2.1",
        "x 1 TXT \"open",
        "x 1 TXT bad )",
        "x 1 TXT ( open",
        "$TTL 4294967295w",
        "$INCLUDE zone",
        "$GENERATE 1-4/0 h$ 60 A 192.0.2.$",
        "$GENERATE 1-2 h${0,100000000,d} 60 NS ns$",
    ] {
        fs::write(&path, line)?;
        assert!(reader(3).parse_file(&path).is_err(), "{line}");
    }
    Ok(())
}
