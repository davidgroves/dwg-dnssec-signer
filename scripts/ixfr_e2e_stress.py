#!/usr/bin/env python3
"""IXFR pipeline stress: primary NOTIFY → signer IXFR/sign/NOTIFY → distribution IXFR.

Measures end-to-end latency from primary update (NOTIFY path) until the
distribution has the new serial. Two stress dimensions:

  rapid   — small (1 RR) updates with controlled overlap (in-flight depth)
  grow    — exponentially growing RR batches (still allowing overlap)
  mixed   — rapid small fire while large batches are injected

Break signals (any ends the run):
  - E2E timeout for an in-flight serial
  - nsupdate / dig failures
  - distribution serial lag growing past a threshold for too long
  - signer xfr_in / xfr_out errors (Prometheus)
  - optional: RSS over daemon limit

Exit status (release hygiene):
  - 0 — all configured phases completed without a break
  - 1 — a break signal fired (or the run failed before collecting samples)
  - 2 — bad arguments / unknown phase

  Pass `--allow-break` (or IXFR_ALLOW_BREAK=1) only when intentionally
  probing the limit; that mode still records `"broke": true` in report.json
  but exits 0 if at least one sample was collected.

Talks to the demo compose stack via `docker compose exec tools` by default.
Outputs JSON + CSV under tmp/ixfr-e2e-stress/<stamp>/ (gitignored via /tmp/).

Example:
  ./demo/scripts/ixfr-stress-00-genzone.sh   # large synthetic zone
  cd demo && docker compose up -d && cd ..
  ./scripts/ixfr_e2e_stress.py
  IXFR_STRESS_OWNERS=50000000 ./demo/scripts/ixfr-stress-00-genzone.sh
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo"
# Defaults match the demo lab (demo/config/signer/inline.toml, demo/scripts/lib.sh).
DEFAULT_ZONE = "ixfrstress."
DEFAULT_TSIG_NAME = "xfer.lab."
ZONE = DEFAULT_ZONE
ZONE_BARE = DEFAULT_ZONE.rstrip(".")
TSIG_NAME = DEFAULT_TSIG_NAME


@dataclass
class Inflight:
    serial: int
    t0: float
    phase: str
    batch_rr: int
    mode: str  # rapid | grow | mixed-small | mixed-large


@dataclass
class Sample:
    serial: int
    phase: str
    mode: str
    batch_rr: int
    e2e_ms: float
    inflight_at_complete: int
    wall_s: float


@dataclass
class BreakInfo:
    reason: str
    detail: str
    at_wall_s: float
    last_serial: int | None = None
    samples: int = 0


@dataclass
class RunState:
    inflight: dict[int, Inflight] = field(default_factory=dict)
    samples: list[Sample] = field(default_factory=list)
    break_info: BreakInfo | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)
    stop: threading.Event = field(default_factory=threading.Event)
    t_start: float = 0.0
    max_inflight_seen: int = 0
    distribution_lag_peak: int = 0


class Tools:
    """DNS helpers via docker compose exec tools (or local dig/nsupdate)."""

    def __init__(self, demo: Path, use_compose: bool):
        self.demo = demo
        self.use_compose = use_compose
        secret = (demo / "secrets" / "xfer.b64").read_text().strip()
        self.tsig = f"hmac-sha512:{TSIG_NAME}:{secret}"
        self.compose = ["docker", "compose"]
        if use_compose:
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
        if self.use_compose:
            cmd = self.compose + ["exec", "-T", "tools"] + argv
            return subprocess.run(
                cmd,
                cwd=self.demo,
                input=input_text,
                text=True,
                capture_output=True,
            )
        return subprocess.run(argv, input=input_text, text=True, capture_output=True)

    def soa_serial(self, host: str) -> int | None:
        r = self._run(
            [
                "dig",
                "+time=3",
                "+tries=2",
                "+short",
                "-y",
                self.tsig,
                f"@{host}",
                ZONE,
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


def scrape_metrics(url: str) -> str:
    try:
        import urllib.request

        with urllib.request.urlopen(url, timeout=3) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001 — best-effort
        return f"# metrics_error {e}\n"


def metric_counter(text: str, prefix: str) -> float:
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        if line.startswith(prefix):
            try:
                return float(line.rsplit(None, 1)[-1])
            except ValueError:
                return 0.0
    return 0.0


def build_update_body(batch_rr: int, tag: str) -> str:
    """Add `batch_rr` unique A records (and delete prior tag set when rotating)."""
    lines = [f"zone {ZONE}"]
    for i in range(batch_rr):
        owner = f"e2e-{tag}-{i}.{ZONE_BARE}."
        lines.append(f"update add {owner} 60 A 198.51.100.{(i % 200) + 1}")
    return "\n".join(lines)


def wait_steady(tools: Tools, timeout: float) -> tuple[int, int, int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        p = tools.soa_serial("primary")
        s = tools.soa_serial("signer")
        d = tools.soa_serial("distribution")
        if p and s and d and p == s == d:
            return p, s, d
        time.sleep(1.0)
    raise RuntimeError("timeout waiting for primary/signer/distribution SOA agreement")


def poller(
    state: RunState,
    tools: Tools,
    *,
    e2e_timeout_s: float,
    lag_break: int,
    lag_grace_s: float,
):
    lag_since = None
    while not state.stop.is_set():
        sec = tools.soa_serial("distribution")
        pri = tools.soa_serial("primary")
        now = time.monotonic()
        with state.lock:
            if sec is not None:
                done = [ser for ser in state.inflight if ser <= sec]
                for ser in done:
                    inf = state.inflight.pop(ser)
                    e2e_ms = (now - inf.t0) * 1000.0
                    state.samples.append(
                        Sample(
                            serial=ser,
                            phase=inf.phase,
                            mode=inf.mode,
                            batch_rr=inf.batch_rr,
                            e2e_ms=e2e_ms,
                            inflight_at_complete=len(state.inflight),
                            wall_s=now - state.t_start,
                        )
                    )
                # timeouts
                for ser, inf in list(state.inflight.items()):
                    if now - inf.t0 > e2e_timeout_s:
                        state.break_info = BreakInfo(
                            reason="e2e_timeout",
                            detail=(
                                f"serial {ser} not on distribution after "
                                f"{e2e_timeout_s:.0f}s (batch_rr={inf.batch_rr} "
                                f"phase={inf.phase})"
                            ),
                            at_wall_s=now - state.t_start,
                            last_serial=ser,
                            samples=len(state.samples),
                        )
                        state.stop.set()
                        return
            if pri is not None and sec is not None:
                lag = max(0, pri - sec)
                state.distribution_lag_peak = max(state.distribution_lag_peak, lag)
                if lag >= lag_break:
                    if lag_since is None:
                        lag_since = now
                    elif now - lag_since >= lag_grace_s:
                        state.break_info = BreakInfo(
                            reason="distribution_lag",
                            detail=(
                                f"distribution lag serials={lag} "
                                f"(primary={pri} distribution={sec}) for "
                                f">{lag_grace_s:.0f}s"
                            ),
                            at_wall_s=now - state.t_start,
                            last_serial=sec,
                            samples=len(state.samples),
                        )
                        state.stop.set()
                        return
                else:
                    lag_since = None
        time.sleep(0.25)


def submit_update(
    state: RunState,
    tools: Tools,
    *,
    phase: str,
    mode: str,
    batch_rr: int,
    tag: str,
    max_inflight: int,
) -> bool:
    """Apply primary update; return False if stop requested."""
    while not state.stop.is_set():
        with state.lock:
            if len(state.inflight) < max_inflight:
                break
        time.sleep(0.05)
    else:
        return False

    before = tools.soa_serial("primary")
    if before is None:
        raise RuntimeError("cannot read primary SOA")

    tools.nsupdate("primary", build_update_body(batch_rr, tag))
    # Wait until primary serial advances (NOTIFY goes out with also-notify).
    deadline = time.monotonic() + 30
    serial = before
    while time.monotonic() < deadline:
        serial = tools.soa_serial("primary")
        if serial is not None and serial > before:
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("primary serial did not advance after nsupdate")

    t0 = time.monotonic()  # clock start: primary has new serial / NOTIFY path
    with state.lock:
        state.inflight[serial] = Inflight(
            serial=serial, t0=t0, phase=phase, batch_rr=batch_rr, mode=mode
        )
        state.max_inflight_seen = max(state.max_inflight_seen, len(state.inflight))
    return not state.stop.is_set()


def watch_metrics(
    state: RunState,
    metrics_url: str,
    zone: str,
    interval: float,
):
    base = scrape_metrics(metrics_url)
    z = zone if zone.endswith(".") else zone + "."

    def count_err(text: str, direction: str) -> float:
        # Label order varies; match zone + outcome loosely.
        total = 0.0
        for line in text.splitlines():
            if line.startswith("#"):
                continue
            if f"inline_xfr_{direction}_total" not in line:
                continue
            if f'zone="{z}"' not in line and f'zone="{zone}"' not in line:
                continue
            if 'outcome="error"' not in line:
                continue
            try:
                total += float(line.rsplit(None, 1)[-1])
            except ValueError:
                pass
        return total

    base_in = count_err(base, "in")
    base_out = count_err(base, "out")
    while not state.stop.wait(interval):
        text = scrape_metrics(metrics_url)
        in_err = count_err(text, "in")
        out_err = count_err(text, "out")
        if in_err > base_in or out_err > base_out:
            with state.lock:
                state.break_info = BreakInfo(
                    reason="xfr_error_metric",
                    detail=(
                        f"xfr_in_error Δ={in_err - base_in} "
                        f"xfr_out_error Δ={out_err - base_out}"
                    ),
                    at_wall_s=time.monotonic() - state.t_start,
                    samples=len(state.samples),
                )
            state.stop.set()
            return


def phase_rapid(state: RunState, tools: Tools, args, run_id: str) -> None:
    n = 0
    while not state.stop.is_set() and n < args.rapid_count:
        n += 1
        if not submit_update(
            state,
            tools,
            phase="rapid",
            mode="rapid",
            batch_rr=1,
            tag=f"{run_id}-r{n}",
            max_inflight=args.rapid_inflight,
        ):
            break
        if args.rapid_gap_ms > 0:
            time.sleep(args.rapid_gap_ms / 1000.0)


def phase_grow(state: RunState, tools: Tools, args, run_id: str) -> None:
    size = args.grow_start
    step = 0
    while not state.stop.is_set() and size <= args.grow_max:
        step += 1
        if not submit_update(
            state,
            tools,
            phase="grow",
            mode="grow",
            batch_rr=size,
            tag=f"{run_id}-g{step}",
            max_inflight=args.grow_inflight,
        ):
            break
        size *= 2
        if args.grow_gap_ms > 0:
            time.sleep(args.grow_gap_ms / 1000.0)


def phase_mixed(state: RunState, tools: Tools, args, run_id: str) -> None:
    """Rapid small updates on a thread; main thread injects growing large batches."""
    stop_rapid = threading.Event()

    def rapid_loop():
        n = 0
        while not state.stop.is_set() and not stop_rapid.is_set() and n < args.mixed_rapid_count:
            n += 1
            try:
                if not submit_update(
                    state,
                    tools,
                    phase="mixed",
                    mode="mixed-small",
                    batch_rr=1,
                    tag=f"{run_id}-m{n}",
                    max_inflight=args.mixed_inflight,
                ):
                    break
            except RuntimeError as e:
                with state.lock:
                    state.break_info = BreakInfo(
                        reason="nsupdate_fail",
                        detail=str(e),
                        at_wall_s=time.monotonic() - state.t_start,
                        samples=len(state.samples),
                    )
                state.stop.set()
                return
            time.sleep(args.rapid_gap_ms / 1000.0)

    t = threading.Thread(target=rapid_loop, name="mixed-rapid", daemon=True)
    t.start()
    size = args.grow_start
    step = 0
    try:
        while not state.stop.is_set() and size <= args.grow_max:
            step += 1
            if not submit_update(
                state,
                tools,
                phase="mixed",
                mode="mixed-large",
                batch_rr=size,
                tag=f"{run_id}-ml{step}",
                max_inflight=args.mixed_inflight,
            ):
                break
            size *= 2
            time.sleep(args.grow_gap_ms / 1000.0)
    finally:
        stop_rapid.set()
        t.join(timeout=60)


def summarize(samples: list[Sample]) -> dict:
    by_phase: dict[str, list[float]] = {}
    for s in samples:
        by_phase.setdefault(s.phase, []).append(s.e2e_ms)

    def stats(xs: list[float]) -> dict:
        if not xs:
            return {}
        xs = sorted(xs)
        def q(p: float) -> float:
            i = min(len(xs) - 1, max(0, int(round(p * (len(xs) - 1)))))
            return xs[i]
        return {
            "n": len(xs),
            "p50_ms": q(0.50),
            "p90_ms": q(0.90),
            "p99_ms": q(0.99),
            "max_ms": xs[-1],
            "mean_ms": sum(xs) / len(xs),
        }

    return {phase: stats(xs) for phase, xs in by_phase.items()}


def drain_inflight(state: RunState, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with state.lock:
            if not state.inflight:
                return
        time.sleep(0.2)


def exit_status(*, broke: bool, samples: int, allow_break: bool) -> int:
    """Release-gate exit code: break fails unless explicitly waived.

    Zero samples is always a failure (no evidence collected).
    """
    if samples == 0:
        return 1
    if not broke:
        return 0
    if allow_break:
        return 0
    return 1


def _self_test() -> int:
    assert exit_status(broke=False, samples=0, allow_break=False) == 1
    assert exit_status(broke=False, samples=10, allow_break=False) == 0
    assert exit_status(broke=True, samples=0, allow_break=False) == 1
    assert exit_status(broke=True, samples=5, allow_break=False) == 1
    assert exit_status(broke=True, samples=0, allow_break=True) == 1
    assert exit_status(broke=True, samples=5, allow_break=True) == 0
    print("ixfr_e2e_stress self-test OK", flush=True)
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--demo", type=Path, default=DEMO)
    p.add_argument("--no-compose", action="store_true", help="Use local dig/nsupdate")
    p.add_argument("--metrics-url", default="http://127.0.0.1:19100/metrics")
    p.add_argument("--out-dir", type=Path, default=None)
    p.add_argument("--steady-timeout", type=float, default=600.0)
    p.add_argument("--e2e-timeout", type=float, default=180.0)
    p.add_argument("--lag-break", type=int, default=64, help="Serial lag that triggers break")
    p.add_argument("--lag-grace", type=float, default=30.0)
    p.add_argument("--drain-timeout", type=float, default=120.0)
    # rapid
    p.add_argument("--rapid-count", type=int, default=200)
    p.add_argument("--rapid-inflight", type=int, default=32)
    p.add_argument("--rapid-gap-ms", type=float, default=0.0)
    # grow
    p.add_argument("--grow-start", type=int, default=1)
    # Cap below a single UPDATE TCP message (~64 KiB). Long owner names under
    # a 25M zone blow past that around ~1k–2k RRs; 256 stays reliable.
    p.add_argument("--grow-max", type=int, default=256)
    p.add_argument("--grow-inflight", type=int, default=4)
    p.add_argument("--grow-gap-ms", type=float, default=50.0)
    # mixed
    p.add_argument("--mixed-rapid-count", type=int, default=100)
    p.add_argument("--mixed-inflight", type=int, default=40)
    p.add_argument(
        "--phases",
        default="rapid,grow,mixed",
        help="Comma list: rapid,grow,mixed",
    )
    p.add_argument(
        "--allow-break",
        action="store_true",
        help=(
            "Exit 0 on BREAK if samples were collected (limit-finding). "
            "Default: BREAK is a harness failure (exit 1). "
            "Also set via IXFR_ALLOW_BREAK=1."
        ),
    )
    p.add_argument(
        "--zone",
        default=os.environ.get("IXFR_ZONE", DEFAULT_ZONE),
        help=f"Zone apex (default: {DEFAULT_ZONE}; env IXFR_ZONE)",
    )
    p.add_argument(
        "--tsig-name",
        default=os.environ.get("IXFR_TSIG_NAME", DEFAULT_TSIG_NAME),
        help=f"TSIG key name (default: {DEFAULT_TSIG_NAME}; env IXFR_TSIG_NAME)",
    )
    p.add_argument(
        "--self-test",
        action="store_true",
        help="Run exit-status assertions and exit (no demo stack needed)",
    )
    args = p.parse_args()

    if args.self_test:
        return _self_test()

    global ZONE, ZONE_BARE, TSIG_NAME
    ZONE = args.zone if args.zone.endswith(".") else f"{args.zone}."
    ZONE_BARE = ZONE.rstrip(".")
    TSIG_NAME = args.tsig_name if args.tsig_name.endswith(".") else f"{args.tsig_name}."

    allow_break = args.allow_break or os.environ.get("IXFR_ALLOW_BREAK", "") == "1"

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out_dir or (ROOT / "tmp" / "ixfr-e2e-stress" / stamp)
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    # UPDATE owners must be unique across re-runs; BIND does not bump SOA when
    # re-adding an identical RR, which the harness would misread as nsupdate_fail.
    run_id = stamp.lower()

    tools = Tools(args.demo, use_compose=not args.no_compose)
    print("==> waiting for primary/signer/distribution SOA agreement…", flush=True)
    serial0, _, _ = wait_steady(tools, args.steady_timeout)
    print(f"    steady serial={serial0}", flush=True)

    state = RunState(t_start=time.monotonic())
    th_poll = threading.Thread(
        target=poller,
        args=(state, tools),
        kwargs={
            "e2e_timeout_s": args.e2e_timeout,
            "lag_break": args.lag_break,
            "lag_grace_s": args.lag_grace,
        },
        name="e2e-poller",
        daemon=True,
    )
    th_met = threading.Thread(
        target=watch_metrics,
        args=(state, args.metrics_url, ZONE),
        kwargs={"interval": 2.0},
        name="metrics-watch",
        daemon=True,
    )
    th_poll.start()
    th_met.start()

    phases = [x.strip() for x in args.phases.split(",") if x.strip()]
    try:
        for phase in phases:
            if state.stop.is_set():
                break
            print(f"==> phase {phase}", flush=True)
            if phase == "rapid":
                phase_rapid(state, tools, args, run_id)
            elif phase == "grow":
                phase_grow(state, tools, args, run_id)
            elif phase == "mixed":
                phase_mixed(state, tools, args, run_id)
            else:
                print(f"unknown phase {phase}", file=sys.stderr)
                return 2
            # brief settle between phases unless broken
            if not state.stop.is_set():
                drain_inflight(state, min(30.0, args.drain_timeout))
    except RuntimeError as e:
        with state.lock:
            state.break_info = BreakInfo(
                reason="nsupdate_fail",
                detail=str(e),
                at_wall_s=time.monotonic() - state.t_start,
                samples=len(state.samples),
            )
        state.stop.set()

    if not state.break_info:
        print("==> draining in-flight…", flush=True)
        drain_inflight(state, args.drain_timeout)
        with state.lock:
            if state.inflight:
                state.break_info = BreakInfo(
                    reason="drain_timeout",
                    detail=f"{len(state.inflight)} serials still in flight",
                    at_wall_s=time.monotonic() - state.t_start,
                    samples=len(state.samples),
                )

    state.stop.set()
    th_poll.join(timeout=5)
    th_met.join(timeout=5)

    samples = list(state.samples)
    broke = state.break_info is not None
    rc = exit_status(broke=broke, samples=len(samples), allow_break=allow_break)
    summary = {
        "zone": ZONE,
        "generated": datetime.now(timezone.utc).isoformat(),
        "steady_serial": serial0,
        "phases": phases,
        "samples": len(samples),
        "max_inflight_seen": state.max_inflight_seen,
        "distribution_lag_peak": state.distribution_lag_peak,
        "broke": broke,
        "passed": rc == 0 and not broke,
        "allow_break": allow_break,
        "break": asdict(state.break_info) if state.break_info else None,
        "latency_by_phase": summarize(samples),
        "config": {
            "rapid_count": args.rapid_count,
            "rapid_inflight": args.rapid_inflight,
            "grow_start": args.grow_start,
            "grow_max": args.grow_max,
            "grow_inflight": args.grow_inflight,
            "mixed_inflight": args.mixed_inflight,
            "e2e_timeout": args.e2e_timeout,
            "lag_break": args.lag_break,
            "allow_break": allow_break,
        },
    }

    report_path = out_dir / "report.json"
    report_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    csv_path = out_dir / "samples.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f,
            fieldnames=[
                "serial",
                "phase",
                "mode",
                "batch_rr",
                "e2e_ms",
                "inflight_at_complete",
                "wall_s",
            ],
        )
        w.writeheader()
        for s in samples:
            w.writerow(asdict(s))

    print(json.dumps(summary, indent=2))
    print(f"wrote {report_path}", flush=True)
    print(f"wrote {csv_path}", flush=True)

    if not samples:
        print(
            "FAIL: zero samples collected (no E2E evidence)",
            file=sys.stderr,
        )
        return rc
    if state.break_info:
        print(
            f"BREAK: {state.break_info.reason}: {state.break_info.detail}",
            file=sys.stderr,
        )
        if allow_break and samples:
            print(
                "waived (--allow-break / IXFR_ALLOW_BREAK=1): exit 0 despite BREAK",
                file=sys.stderr,
            )
        return rc
    print("OK — completed all phases without break", flush=True)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
