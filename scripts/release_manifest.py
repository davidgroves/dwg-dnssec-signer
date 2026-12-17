#!/usr/bin/env python3
"""Write / update Track B run manifests (machine-readable release checklist).

Used by release_gates.sh. Never coerce skipped stages to passed.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def git_info() -> dict:
    out = {
        "sha": None,
        "short": None,
        "dirty": None,
        "describe": None,
    }
    try:
        out["sha"] = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        out["short"] = out["sha"][:12]
        dirty = subprocess.call(
            ["git", "-C", str(ROOT), "diff", "--quiet"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        staged = subprocess.call(
            ["git", "-C", str(ROOT), "diff", "--cached", "--quiet"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        out["dirty"] = dirty != 0 or staged != 0
        try:
            out["describe"] = subprocess.check_output(
                ["git", "-C", str(ROOT), "describe", "--tags", "--always", "--dirty"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        except subprocess.CalledProcessError:
            out["describe"] = out["short"]
    except (OSError, subprocess.CalledProcessError):
        pass
    return out


def tool_versions() -> dict:
    versions: dict = {}
    for tool in ("rustc", "cargo"):
        try:
            versions[tool] = subprocess.check_output(
                [tool, "--version"], text=True, stderr=subprocess.DEVNULL
            ).strip()
        except (OSError, subprocess.CalledProcessError):
            versions[tool] = None
    return versions


def host_info() -> dict:
    mem_bytes = None
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                # kB
                mem_bytes = int(line.split()[1]) * 1024
                break
    except OSError:
        pass
    cpu = platform.processor() or None
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "cpu": cpu,
        "mem_bytes": mem_bytes,
        "hostname": platform.node(),
    }


def bind_image_digest() -> str | None:
    image = os.environ.get("DWG_BIND_IMAGE", "internetsystemsconsortium/bind9:9.21")
    for engine in ("docker", "podman"):
        try:
            out = subprocess.check_output(
                [engine, "image", "inspect", "--format", "{{index .RepoDigests 0}}", image],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if out:
                return out
        except (OSError, subprocess.CalledProcessError):
            continue
    return image


def parse_cargo_suites(log_path: Path) -> list[dict]:
    """Parse last 'test result:' line per suite from integration.log."""
    if not log_path.is_file():
        return []
    text = log_path.read_text(encoding="utf-8", errors="replace")
    # Cargo prints "==> cargo test ..." then later "test result: ok. N passed; ..."
    suites: list[dict] = []
    current_cmd: str | None = None
    last_result_for_cmd: dict[str, dict] = {}
    for line in text.splitlines():
        if line.startswith("==> "):
            current_cmd = line[4:].strip()
            continue
        m = re.search(
            r"test result:\s*(ok|FAILED)\.\s*"
            r"(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored",
            line,
        )
        if m and current_cmd:
            last_result_for_cmd[current_cmd] = {
                "command": current_cmd,
                "status": "passed" if m.group(1) == "ok" else "failed",
                "passed": int(m.group(2)),
                "failed": int(m.group(3)),
                "ignored": int(m.group(4)),
            }
    # Preserve order of first appearance of each command
    seen: set[str] = set()
    for line in text.splitlines():
        if line.startswith("==> "):
            cmd = line[4:].strip()
            if cmd in last_result_for_cmd and cmd not in seen:
                suites.append(last_result_for_cmd[cmd])
                seen.add(cmd)
    return suites


def count_soft_skips(log_path: Path) -> int:
    if not log_path.is_file():
        return 0
    text = log_path.read_text(encoding="utf-8", errors="replace")
    # Soft-skip markers used across the suite
    patterns = (
        r"(?i)skipping\b",
        r"(?i)\bsoft[- ]?skip\b",
        r"(?i)BIND (container|tools) (missing|not available)",
    )
    n = 0
    for line in text.splitlines():
        if any(re.search(pat, line) for pat in patterns):
            n += 1
    return n


def empty_manifest() -> dict:
    return {
        "schema": 1,
        "generated": datetime.now(timezone.utc).isoformat(),
        "git": git_info(),
        "toolchain": tool_versions(),
        "host": host_info(),
        "bind_image": bind_image_digest(),
        "stages": {
            "integration": {"status": "unverified"},
            "system_tests": {"status": "unverified"},
            "stress_rss": {"status": "unverified"},
            "bench_com": {"status": "unverified"},
            "offline_matrix": {"status": "skipped"},
            "daemon_matrix": {"status": "skipped"},
            "ixfr_e2e": {"status": "skipped"},
            "ui_e2e": {"status": "skipped"},
            "mtl_interop": {"status": "skipped"},
        },
        "suites": [],
        "soft_skips": 0,
        "verdict": "INCOMPLETE",
    }


def compute_verdict(stages: dict) -> str:
    required = ("integration", "system_tests", "stress_rss", "bench_com")
    for name in required:
        st = stages.get(name, {}).get("status")
        if st == "failed" or st == "unverified":
            if st == "failed":
                return "FAIL"
            return "INCOMPLETE"
        if st == "skipped":
            return "INCOMPLETE"
    for name in required:
        if stages.get(name, {}).get("status") != "passed":
            return "INCOMPLETE"
    # Optional stages: failed → FAIL; skipped OK
    for name, info in stages.items():
        if name in required:
            continue
        if info.get("status") == "failed":
            return "FAIL"
    return "PASS"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report-dir", type=Path, required=True)
    p.add_argument(
        "--init",
        action="store_true",
        help="Create a fresh manifest.json",
    )
    p.add_argument(
        "--set-stage",
        nargs=2,
        metavar=("NAME", "STATUS"),
        help="Set stage status: passed|failed|skipped|unverified",
    )
    p.add_argument("--stage-detail", default=None, help="JSON object merged into stage")
    p.add_argument(
        "--parse-integration-log",
        action="store_true",
        help="Parse REPORT_DIR/integration.log into suites + soft_skips",
    )
    p.add_argument(
        "--fail-on-soft-skips",
        action="store_true",
        help="Exit 1 if soft_skips > 0 after parse",
    )
    args = p.parse_args()

    report_dir = args.report_dir.resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / "manifest.json"

    if args.init or not path.is_file():
        manifest = empty_manifest()
    else:
        manifest = json.loads(path.read_text(encoding="utf-8"))

    if args.set_stage:
        name, status = args.set_stage
        if status not in ("passed", "failed", "skipped", "unverified"):
            print(f"bad status: {status}", file=sys.stderr)
            return 2
        stage = dict(manifest.setdefault("stages", {}).get(name, {}))
        stage["status"] = status
        if args.stage_detail:
            stage.update(json.loads(args.stage_detail))
        manifest["stages"][name] = stage

    if args.parse_integration_log:
        log = report_dir / "integration.log"
        # Prefer last run only: truncate suites to those after final header if present
        suites = parse_cargo_suites(log)
        manifest["suites"] = suites
        manifest["soft_skips"] = count_soft_skips(log)
        integ = manifest.setdefault("stages", {}).setdefault("integration", {})
        if suites and all(s.get("status") == "passed" for s in suites):
            if integ.get("status") not in ("failed",):
                integ["status"] = "passed"
        elif suites and any(s.get("status") == "failed" for s in suites):
            integ["status"] = "failed"

    manifest["generated"] = datetime.now(timezone.utc).isoformat()
    manifest["verdict"] = compute_verdict(manifest.get("stages", {}))
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(path)

    if args.fail_on_soft_skips and manifest.get("soft_skips", 0) > 0:
        print(
            f"FAIL: {manifest['soft_skips']} soft-skip line(s) in integration.log",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
