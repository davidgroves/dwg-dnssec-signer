"""Gate a command's Linux or macOS high-water RSS, independent of --stats."""

import argparse
import os
from pathlib import Path
import sys
import time


def rss_unit_bytes():
    # wait4 reports KiB on Linux, but bytes on macOS. Never guess elsewhere.
    unit = {"linux": 1024, "darwin": 1}.get(sys.platform)
    if unit is None or not hasattr(os, "wait4"):
        raise SystemExit("UNVERIFIED: need Linux or macOS wait4 for peak RSS")
    return unit


def measure(argv, limit_gib, report=None, *, owners=None):
    """Use limit_gib=None only for informational, sub-GiB functional tests."""
    unit = rss_unit_bytes()
    if limit_gib is not None and limit_gib <= 0:
        raise ValueError("RSS limit must be positive")

    # No shell, pipe or PTY between us and the child. In particular, TUI runs
    # inherit the original terminal on all three standard descriptors.
    start = time.monotonic_ns()
    pid = os.posix_spawnp(argv[0], argv, os.environ)
    _, status, usage = os.wait4(pid, 0)
    elapsed = time.monotonic_ns() - start
    code = os.waitstatus_to_exitcode(status)
    peak = usage.ru_maxrss * unit
    limit = None if limit_gib is None else limit_gib << 30
    summary = f"exit={code} wall_ms={elapsed // 1_000_000} os_peak_rss_bytes={peak}"
    summary += " rss_gate=off" if limit is None else f" limit_bytes={limit}"
    if owners is not None and elapsed > 0 and code == 0:
        summary += f" zone_owners_per_s={owners * 1e9 / elapsed:.1f}"
    print(summary, flush=True)
    if report is not None:
        report.write_text(summary + "\n", encoding="ascii")
    if peak <= 0:
        print("UNVERIFIED: no OS RSS measurement", file=sys.stderr)
        return 2
    if limit is not None and peak > limit:
        print("FAIL: process exceeded its RSS limit", file=sys.stderr)
        return 1
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit-gib", type=int, required=True)
    parser.add_argument("--report", type=Path)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not args.command:
        parser.error("missing command")
    sys.exit(measure(args.command, args.limit_gib, args.report))
