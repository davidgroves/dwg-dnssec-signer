#!/usr/bin/env python3
"""Pace DNS UPDATEs at X deltas/sec with Y RR changes each; measure serial e2e latency.

Used by demo/scripts/bench-04-alg-notify-rate.sh against a throwaway inline
daemon (live-lib). Models NOTIFY→IXFR-style incremental signing load: each
delta is Y RR mutations that must be signed before the SOA advances.

Example:
  python3 -B scripts/bench_daemon_rate.py \\
    --demo demo --server dwg-lab-live-rate13 --zone ratematrix. \\
    --x 10 --y 32 --duration 60 --out /tmp/rate.json
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def quantile(xs: list[float], q: float) -> float | None:
    if not xs:
        return None
    ys = sorted(xs)
    i = min(len(ys) - 1, max(0, int(round(q * (len(ys) - 1)))))
    return ys[i]


class Tools:
    def __init__(self, demo: Path, tsig_name: str):
        self.demo = demo
        secret = (demo / "secrets" / "xfer.b64").read_text().strip()
        self.tsig = f"hmac-sha512:{tsig_name}:{secret}"
        self.compose = ["docker", "compose"]
        try:
            subprocess.run(
                self.compose + ["version"],
                cwd=demo,
                check=True,
                capture_output=True,
            )
        except (OSError, subprocess.CalledProcessError):
            self.compose = ["docker-compose"]

    def _run(self, argv: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess:
        cmd = self.compose + ["exec", "-T", "tools"] + argv
        return subprocess.run(
            cmd,
            cwd=self.demo,
            input=input_text,
            text=True,
            capture_output=True,
        )

    def soa_serial(self, host: str, zone: str) -> int | None:
        r = self._run(
            [
                "dig",
                "+time=3",
                "+tries=2",
                "+short",
                "-y",
                self.tsig,
                f"@{host}",
                zone,
                "SOA",
            ]
        )
        if r.returncode != 0:
            return None
        parts = r.stdout.split()
        if len(parts) < 3:
            return None
        try:
            return int(parts[2])
        except ValueError:
            return None

    def nsupdate(self, server: str, body: str) -> None:
        payload = f"server {server} 53\n{body}\nsend\n"
        r = self._run(
            ["nsupdate", "-v", "-y", self.tsig],
            input_text=payload,
        )
        if r.returncode != 0:
            raise RuntimeError(
                f"nsupdate @{server} failed: {r.stderr.strip() or r.stdout.strip()}"
            )


def build_body(zone: str, batch_rr: int, seq: int) -> str:
    bare = zone.rstrip(".")
    lines = [f"zone {zone}"]
    for i in range(batch_rr):
        owner = f"rate-s{seq}-n{i}.{bare}."
        lines.append(f"update add {owner} 60 A 203.0.113.{(i % 200) + 1}")
    return "\n".join(lines)


def scrape_rss_bytes(container: str) -> int | None:
    """Best-effort RSS from Prometheus text inside the throwaway container."""
    try:
        r = subprocess.run(
            [
                "docker",
                "exec",
                container,
                "sh",
                "-c",
                "wget -qO- http://127.0.0.1:9100/metrics 2>/dev/null || "
                "curl -fsS http://127.0.0.1:9100/metrics 2>/dev/null",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    for line in r.stdout.splitlines():
        if line.startswith("#"):
            continue
        if line.startswith("rss_bytes ") or line.startswith("rss_bytes{"):
            try:
                return int(float(line.rsplit(None, 1)[-1]))
            except ValueError:
                return None
    return None


def run_profile(
    tools: Tools,
    *,
    server: str,
    zone: str,
    x: float,
    y: int,
    duration_s: float,
    e2e_timeout_s: float,
    container: str | None,
) -> dict:
    interval = 1.0 / x if x > 0 else 1.0
    latencies: list[float] = []
    fails = 0
    sent = 0
    t0 = time.monotonic()
    deadline = t0 + duration_s
    next_at = t0
    seq = 0

    while time.monotonic() < deadline:
        now = time.monotonic()
        if now < next_at:
            time.sleep(min(0.005, next_at - now))
            continue
        next_at += interval
        seq += 1
        before = tools.soa_serial(server, zone)
        if before is None:
            fails += 1
            continue
        body = build_body(zone, y, seq)
        t_send = time.monotonic()
        try:
            tools.nsupdate(server, body)
        except RuntimeError:
            fails += 1
            continue
        sent += 1
        target = before + 1
        ok = False
        while time.monotonic() - t_send < e2e_timeout_s:
            cur = tools.soa_serial(server, zone)
            if cur is not None and cur >= target:
                latencies.append((time.monotonic() - t_send) * 1000.0)
                ok = True
                break
            time.sleep(0.05)
        if not ok:
            fails += 1

    elapsed = max(time.monotonic() - t0, 1e-9)
    achieved = sent / elapsed
    rss = scrape_rss_bytes(container) if container else None
    p50 = quantile(latencies, 0.50)
    p99 = quantile(latencies, 0.99)
    return {
        "target_x": x,
        "target_y": y,
        "duration_s": duration_s,
        "sent": sent,
        "fails": fails,
        "samples": len(latencies),
        "elapsed_s": round(elapsed, 3),
        "achieved_deltas_per_s": round(achieved, 3),
        "p50_ms": None if p50 is None else round(p50, 1),
        "p99_ms": None if p99 is None else round(p99, 1),
        "mean_ms": None if not latencies else round(statistics.mean(latencies), 1),
        "max_ms": None if not latencies else round(max(latencies), 1),
        "rss_bytes": rss,
        "broke": fails > 0 and len(latencies) == 0,
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--demo", type=Path, required=True)
    p.add_argument("--server", required=True, help="DNS host alias (throwaway daemon)")
    p.add_argument("--zone", required=True)
    p.add_argument("--x", type=float, required=True, help="Target deltas per second")
    p.add_argument("--y", type=int, required=True, help="RR changes per delta")
    p.add_argument("--duration", type=float, required=True, help="Seconds to sustain")
    p.add_argument("--e2e-timeout", type=float, default=30.0)
    p.add_argument("--tsig-name", default=os.environ.get("TSIG_NAME", "xfer.lab."))
    p.add_argument("--container", default=None, help="Docker name for RSS scrape")
    p.add_argument("--alg", type=int, default=None)
    p.add_argument("--profile", default="custom")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--git", default="")
    args = p.parse_args()

    tools = Tools(args.demo.resolve(), args.tsig_name)
    result = run_profile(
        tools,
        server=args.server,
        zone=args.zone,
        x=args.x,
        y=args.y,
        duration_s=args.duration,
        e2e_timeout_s=args.e2e_timeout,
        container=args.container,
    )
    report = {
        "schema": 1,
        "bench": "daemon_rate",
        "profile": args.profile,
        "alg": args.alg,
        "zone": args.zone,
        "server": args.server,
        "git": args.git or None,
        "generated": datetime.now(timezone.utc).isoformat(),
        **result,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(args.out)
    if result["broke"] or result["samples"] == 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
