"""Linux/macOS 1 GiB RSS gate: full NSEC3 and a single large cut (NSEC and NSEC3).

Run with python3 -B scripts/stress_rss.py. The full gate needs 12 GiB free in OUT_DIR
(default tmp/stress); temporary zones, keys and spills are removed on exit.
"""

import argparse
from collections import Counter
import hashlib
from itertools import product
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import time

from measure_rss import measure, rss_unit_bytes


ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target/release/dwg-dnssec-signer"
OWNERS = 6_000_000
QUICK_OWNERS = 4096
APEX = ("example. 900 IN SOA ns.example. admin.example. 1 1800 900 604800 900\n"
        "example. 900 IN NS ns.example.\n"
        "ns.example. 900 IN A 192.0.2.1\n")


def build(*options):
    subprocess.run(["cargo", "build", "--release", "--locked", "--bin", BIN.name,
                    "--target-dir", ROOT / "target", *options], cwd=ROOT, check=True)


def generate(path, glue):
    with path.open("x", encoding="ascii") as zone:
        zone.write(APEX)
        # Descending input forces reordering. The authoritative ns.example.
        # follows the entire cut in canonical order, ending NSEC lookahead.
        if glue:
            zone.write("cut.example. 900 IN NS d00000000.cut.example.\n")
            record = "d{:08d}.cut.example. 900 IN A 192.0.2.2\n"
        else:
            # No opt-out: every insecure delegation needs a signed NSEC3.
            record = "d{:08d}.example. 900 IN NS ns.example.\n"
        for i in reversed(range(OWNERS)):
            zone.write(record.format(i))


def check_counts(path, expected):
    # Matching outputs alone wouldn't catch both runs dropping the same glue
    # or erroneously opting out every delegation.
    with path.open("rb") as zone:
        counts = Counter(line.split(None, 4)[3] for line in zone if line.strip())
    if any(counts[k] != v for k, v in expected.items()):
        raise SystemExit(f"FAIL: expected {expected}, got {counts}")


def run_case(work, keys, now, denial, glue):
    print(f"denial={denial} glue={glue} owners={OWNERS}", flush=True)
    zone = work / "input.zone"
    generate(zone, glue)
    anchor, = keys.glob("*.key")
    for gib in (4, 1):
        signed = work / f"{gib}G.signed"
        common = ["--zone", "example.", "--now", now, "--threads", "16",
                  "--memory-limit", f"{gib}G", "--tmpdir", work / "spill", "--stats"]
        for action, args in (
            ("sign", ["--input", zone, "--output", signed, "--denial", denial,
                      "--key-dir", keys, "--jitter", "0", "--quiet"]),
            ("verify", ["--input", signed, "--publication", "--trust-anchor", anchor]),
        ):
            print(f"{action} budget={gib}G", flush=True)
            rc = measure([BIN, action, *common, *args], gib)
            if rc:
                raise SystemExit(f"FAIL: {action} under {gib}G (exit={rc})")

    subprocess.run(["cmp", work / "4G.signed", work / "1G.signed"], check=True)
    check_counts(work / "1G.signed", {
        b"NS": 2 if glue else OWNERS + 1,
        b"A": OWNERS + 1 if glue else 1,
        denial.upper().encode(): 3 if glue else OWNERS + 2,
        b"DNSKEY": 1,
    })


def cpu_model():
    if platform.system() == "Darwin":
        try:
            return subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
        except (OSError, subprocess.CalledProcessError):
            return platform.processor() or "unknown"
    # A Pi may only report CPU part numbers in /proc/cpuinfo.
    try:
        lines = Path("/proc/cpuinfo").read_text().splitlines()
        fields = {k.strip(): v.strip() for k, _, v in (line.partition(":") for line in lines)}
        for field in ("model name", "Model", "Hardware", "Processor"):
            if fields.get(field):
                return fields[field]
        return Path("/proc/device-tree/model").read_text().rstrip("\0\n")
    except OSError:
        return platform.processor() or "unknown"


def quick_inputs(work):
    # Public RFC 8032 §7.1 TEST 1 fixture, never a production key. Together
    # with --now this makes signed bytes comparable across machines and runs.
    anchor = work / "Kexample+015+14017.key"
    anchor.write_text("example. IN DNSKEY 257 3 15 "
                      "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n", encoding="ascii")
    private = anchor.with_suffix(".private")
    private.touch(mode=0o600)
    private.write_text("Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\n"
                       "PrivateKey: nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=\n",
                       encoding="ascii")
    path = work / "input.zone"
    with path.open("x", encoding="ascii") as zone:
        zone.write(APEX)
        for i in reversed(range(QUICK_OWNERS)):
            data = "A 192.0.2.2" if i % 4 else "NS ns.example."
            # Exercise lowercase across a vector boundary and ignore syntax
            # after the comment delimiter without forcing parser fallback.
            comment = ' ; "(' if i % 8 == 0 else ""
            zone.write(f"D{i:08d}.EXamplE. 900 IN {data}{comment}\n")
    return path, anchor


def quick_case(work, binary, zone, anchor, denial, threads, budget):
    signed = work / "output.signed"
    common = ["--zone", "example.", "--now", "1700000000", "--threads", str(threads),
              "--memory-limit", budget]
    # Quick RSS cases use opt-out NSEC3 (headline path) when denial is nsec3.
    denial_cli = "nsec3optout" if denial == "nsec3" else denial
    sign = ["--input", zone, "--output", signed, "--denial", denial_cli,
            "--key", anchor.with_suffix(""), "--jitter", "0", "--quiet",
            "--zonemd", "sha384"]
    forced = budget == "8M"
    if forced:
        sign.append("--skip-clean")
    verify = ["--input", signed, "--publication", "--trust-anchor", anchor]
    for action, args in (("sign", sign), ("verify", verify)):
        print(f"build={binary.name} denial={denial} threads={threads} "
              f"budget={budget} action={action}", flush=True)
        spill = work / action
        rc = measure([binary, action, *common, "--tmpdir", spill, *args],
                     None if forced else 1, owners=QUICK_OWNERS + 2)
        if rc:
            raise SystemExit(f"FAIL: {action} under {budget} (exit={rc})")
        if forced and action == "sign" and len(list(spill.glob("run-*.bin"))) < 2:
            raise SystemExit("FAIL: expected multiple external sort runs")
    return signed


def quick(work):
    print(f"os={platform.system()} {platform.release()} arch={platform.machine()} "
          f"cpu={cpu_model()!r} logical_cpus={os.cpu_count()} threads=1,4", flush=True)
    print(f"Quick Ed25519 + ZONEMD SHA-384, zone_owners={QUICK_OWNERS + 2}; "
          "NSEC3 uses opt-out. 1G runs gate RSS. "
          "8M forced spill is functional only (sub-GiB untested, RSS not gated).",
          flush=True)
    # Snapshot each build before Cargo relinks the shared release path. Finish
    # both builds before timing, leaving the default binary in target/release.
    scalar, default = work / "force-scalar", work / "default"
    build("--features", "force-scalar")
    shutil.copy2(BIN, scalar)
    build()
    shutil.copy2(BIN, default)
    zone, anchor = quick_inputs(work)
    for denial, budgets in (("nsec", ("1G",)), ("nsec3", ("1G", "8M"))):
        reference = work / f"{denial}.signed"
        for budget, binary, threads in product(budgets, (default, scalar), (1, 4)):
            with tempfile.TemporaryDirectory(dir=work) as case:
                signed = quick_case(Path(case), binary, zone, anchor, denial, threads, budget)
                if not reference.exists():
                    signed.rename(reference)
                else:
                    subprocess.run(["cmp", reference, signed], check=True)
        cuts = QUICK_OWNERS // 4
        check_counts(reference, {
            b"A": QUICK_OWNERS - cuts + 1, b"NS": cuts + 1, b"DNSKEY": 1, b"ZONEMD": 1,
            denial.upper().encode(): QUICK_OWNERS + 2 - (cuts if denial == "nsec3" else 0),
        })
        print(f"denial={denial} sha256={hashlib.sha256(reference.read_bytes()).hexdigest()}")
    print("PASS: quick anchored verification and byte parity (not the full stress gate)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true",
                        help="compare default and force-scalar releases on a small fixed zone")
    args = parser.parse_args()
    rss_unit_bytes()
    out = Path(os.environ.get("OUT_DIR", ROOT / "tmp/stress")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if args.quick:
        with tempfile.TemporaryDirectory(dir=out, prefix="quick-") as run:
            quick(Path(run))
        return
    if shutil.disk_usage(out).free < 12 << 30:
        raise SystemExit(f"UNVERIFIED: need 12 GiB free in {out}")
    build()
    with tempfile.TemporaryDirectory(dir=out, prefix="rss-") as run:
        keys = Path(run) / "keys"
        subprocess.run([BIN, "keygen", "--zone", "example.", "--algorithm", "ed25519",
                        "--role", "csk", "--out-dir", keys], check=True)
        # Pick one clock after activation for *all* signatures and verifications.
        now = str(int(time.time()) + 1)
        for denial, glue in (("nsec3", False), ("nsec", True), ("nsec3", True)):
            with tempfile.TemporaryDirectory(dir=run) as case:
                run_case(Path(case), keys, now, denial, glue)
    print("PASS: 1 GiB sign/verify and byte-for-byte parity with 4 GiB")


if __name__ == "__main__":
    main()
