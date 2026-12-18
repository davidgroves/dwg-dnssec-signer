#!/usr/bin/env python3
"""State + ETA helpers for scripts/do-release.sh.

Stamp file: tmp/release-reports/<stamp>/do-release-state.json
Never coerce skipped stages to passed. Cut steps require clean_full_run.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "tmp" / "release-reports"
STATE_NAME = "do-release-state.json"

# Midpoint budgets (seconds) from RELEASE.md wall-clock ranges.
BUDGET_S: dict[str, int] = {
    "prereqs": 60,
    "track_a": 120,
    "integration": 15 * 60,
    "system_tests": 15 * 60,
    "stress_rss": 10 * 60,
    "bench_com": 20 * 60,
    "offline_matrix": 50 * 60,
    "daemon_matrix": 20 * 60,
    "ixfr_e2e": 30 * 60,
    "ui_e2e": 15 * 60,
    "mtl_interop": 10 * 60,
    "assemble_report": 5 * 60,
    "clean_gate": 30,
    "install_baseline": 30,
    "bump_commit": 120,
    "release_check": 180,
    "tag_push": 60,
    "wait_release": 20 * 60,
    "attach": 120,
}

REQUIRED_EVIDENCE = (
    "integration",
    "system_tests",
    "stress_rss",
    "bench_com",
    "offline_matrix",
    "assemble_report",
)

CUT_STEPS = (
    "install_baseline",
    "bump_commit",
    "release_check",
    "tag_push",
    "wait_release",
    "attach",
)

STEP_ORDER = (
    "prereqs",
    "track_a",
    "integration",
    "system_tests",
    "stress_rss",
    "bench_com",
    "offline_matrix",
    "daemon_matrix",
    "ixfr_e2e",
    "ui_e2e",
    "mtl_interop",
    "assemble_report",
    "clean_gate",
    "install_baseline",
    "bump_commit",
    "release_check",
    "tag_push",
    "wait_release",
    "attach",
)

STEP_LABELS = {
    "prereqs": "Prerequisites",
    "track_a": "Track A CI (same SHA)",
    "integration": "Cargo integration",
    "system_tests": "Container system tests",
    "stress_rss": "RSS stress (6M)",
    "bench_com": ".com 8 GiB gate",
    "offline_matrix": "Offline alg×denial matrix",
    "daemon_matrix": "Daemon paced-rate matrix",
    "ixfr_e2e": "IXFR E2E (optional)",
    "ui_e2e": "UI Playwright E2E (optional)",
    "mtl_interop": "MTL interop (optional)",
    "assemble_report": "Assemble report + baseline compare",
    "clean_gate": "Clean full-run gate",
    "install_baseline": "Install release baseline",
    "bump_commit": "Version bump + commit",
    "release_check": "Pre-tag release_check",
    "tag_push": "Tag + push",
    "wait_release": "Wait for GitHub Release",
    "attach": "Attach report zip",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stamp_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def state_path(report_dir: Path) -> Path:
    return report_dir / STATE_NAME


def load_state(report_dir: Path) -> dict[str, Any]:
    path = state_path(report_dir)
    if not path.is_file():
        raise SystemExit(f"missing state: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def save_state(report_dir: Path, state: dict[str, Any]) -> None:
    report_dir.mkdir(parents=True, exist_ok=True)
    path = state_path(report_dir)
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def empty_step(step_id: str, enabled: bool = True) -> dict[str, Any]:
    return {
        "id": step_id,
        "label": STEP_LABELS.get(step_id, step_id),
        "status": "pending" if enabled else "skipped",
        "enabled": enabled,
        "started_at": None,
        "ended_at": None,
        "duration_s": None,
        "log": None,
        "note": None,
        "eta_s": BUDGET_S.get(step_id),
        "eta_source": "budget",
    }


def historical_etas() -> dict[str, tuple[int, str]]:
    """Best prior duration_s per step from recent PASS stamps / state files."""
    found: dict[str, tuple[int, str]] = {}
    if not REPORTS.is_dir():
        return found
    stamps = sorted(
        [p for p in REPORTS.iterdir() if p.is_dir()],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for stamp in stamps[:12]:
        sp = stamp / STATE_NAME
        if sp.is_file():
            try:
                st = json.loads(sp.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            for step in st.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                sid = step.get("id")
                dur = step.get("duration_s")
                if sid and isinstance(dur, (int, float)) and dur > 0 and sid not in found:
                    found[sid] = (int(dur), f"historical:{stamp.name}")
        man = stamp / "manifest.json"
        if man.is_file():
            try:
                m = json.loads(man.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            stages = m.get("stages") or {}
            for sid, info in stages.items():
                if not isinstance(info, dict):
                    continue
                dur = info.get("duration_s")
                if sid and isinstance(dur, (int, float)) and dur > 0 and sid not in found:
                    found[sid] = (int(dur), f"manifest:{stamp.name}")
    return found


def apply_etas(steps: list[dict[str, Any]]) -> str:
    hist = historical_etas()
    source = "budget"
    for step in steps:
        sid = step["id"]
        if sid in hist:
            step["eta_s"], step["eta_source"] = hist[sid]
            source = "historical"
        else:
            step["eta_s"] = BUDGET_S.get(sid)
            step["eta_source"] = "budget"
    return source


def new_state(
    report_dir: Path,
    version: str,
    *,
    ixfr: bool = False,
    ui_e2e: bool = False,
    mtl: bool = False,
    auto_approve: bool = False,
    clean: bool = True,
) -> dict[str, Any]:
    ver = version[1:] if version.startswith("v") else version
    tag = f"v{ver}"
    steps = []
    for sid in STEP_ORDER:
        enabled = True
        if sid == "ixfr_e2e" and not ixfr:
            enabled = False
        if sid == "ui_e2e" and not ui_e2e:
            enabled = False
        if sid == "mtl_interop" and not mtl:
            enabled = False
        steps.append(empty_step(sid, enabled=enabled))
    eta_source = apply_etas(steps)
    state: dict[str, Any] = {
        "schema": 1,
        "version": ver,
        "tag": tag,
        "report_dir": str(report_dir),
        "created_at": utc_now(),
        "updated_at": utc_now(),
        "flags": {
            "ixfr": ixfr,
            "ui_e2e": ui_e2e,
            "mtl": mtl,
            "auto_approve": auto_approve,
            "clean_start": clean,
        },
        "clean_full_run": False,
        "partial_or_resume": not clean,
        "eta_source": eta_source,
        "last_failure": None,
        "steps": steps,
    }
    if not clean:
        for step in state["steps"]:
            if step["id"] in CUT_STEPS:
                step["status"] = "blocked"
                step["note"] = "cut blocked until clean full run"
    save_state(report_dir, state)
    return state


def find_step(state: dict[str, Any], step_id: str) -> dict[str, Any]:
    for step in state["steps"]:
        if step["id"] == step_id:
            return step
    raise KeyError(step_id)


def set_step_status(
    state: dict[str, Any],
    step_id: str,
    status: str,
    *,
    note: str | None = None,
    log: str | None = None,
    mark_unclean: bool = False,
) -> dict[str, Any]:
    step = find_step(state, step_id)
    now = utc_now()
    if status == "running":
        step["started_at"] = now
        step["ended_at"] = None
        step["duration_s"] = None
    elif status in ("passed", "failed", "skipped", "blocked"):
        if step.get("started_at") and not step.get("ended_at"):
            step["ended_at"] = now
            try:
                t0 = datetime.strptime(step["started_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=timezone.utc
                )
                step["duration_s"] = int(
                    (datetime.now(timezone.utc) - t0).total_seconds()
                )
            except ValueError:
                step["duration_s"] = None
        else:
            step["ended_at"] = step.get("ended_at") or now
    step["status"] = status
    if note is not None:
        step["note"] = note
    if log is not None:
        step["log"] = log
    if status == "failed":
        state["last_failure"] = {"step": step_id, "at": now, "note": note}
    if mark_unclean or (status == "skipped" and step_id in REQUIRED_EVIDENCE):
        state["clean_full_run"] = False
        state["partial_or_resume"] = True
        for cut in state["steps"]:
            if cut["id"] in CUT_STEPS and cut["status"] not in ("passed",):
                cut["status"] = "blocked"
                cut["note"] = "cut blocked until clean full run"
    state["updated_at"] = now
    return state


def recompute_clean_full_run(state: dict[str, Any]) -> bool:
    if state.get("partial_or_resume"):
        state["clean_full_run"] = False
        return False
    for sid in REQUIRED_EVIDENCE:
        step = find_step(state, sid)
        if step.get("status") != "passed":
            state["clean_full_run"] = False
            return False
    state["clean_full_run"] = True
    return True


def remaining_eta_s(state: dict[str, Any]) -> tuple[int, str]:
    total = 0
    source = state.get("eta_source") or "budget"
    for step in state["steps"]:
        if not step.get("enabled", True):
            continue
        st = step.get("status")
        if st in ("passed", "skipped", "blocked"):
            continue
        eta = step.get("eta_s") or BUDGET_S.get(step["id"], 0)
        if st == "running" and step.get("started_at"):
            try:
                t0 = datetime.strptime(step["started_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=timezone.utc
                )
                elapsed = int((datetime.now(timezone.utc) - t0).total_seconds())
                eta = max(0, int(eta) - elapsed)
            except ValueError:
                pass
        total += int(eta or 0)
        if str(step.get("eta_source", "")).startswith("historical"):
            source = "historical"
    return total, source


def fmt_duration(seconds: int | float | None) -> str:
    if seconds is None:
        return "—"
    s = int(max(0, seconds))
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    if h:
        return f"{h}h{m:02d}m"
    if m:
        return f"{m}m{sec:02d}s"
    return f"{sec}s"


def cut_allowed(state: dict[str, Any], report_dir: Path) -> tuple[bool, str]:
    if state.get("partial_or_resume") and not state.get("clean_full_run"):
        return (
            False,
            "Resume/partial run — cut blocked. Re-run with --clean for a full PASS before tagging.",
        )
    recompute_clean_full_run(state)
    if not state.get("clean_full_run"):
        return False, "clean_full_run is false — required evidence steps not all passed"
    man = report_dir / "manifest.json"
    if man.is_file():
        try:
            verdict = json.loads(man.read_text(encoding="utf-8")).get("verdict")
            if verdict and verdict != "PASS":
                return False, f"manifest verdict is {verdict}, need PASS"
        except (OSError, json.JSONDecodeError):
            pass
    baseline = report_dir / "perf-baseline.json"
    if not baseline.is_file():
        return False, "missing perf-baseline.json — assemble_report must PASS first"
    return True, "ok"


def newest_resume_dir() -> Path | None:
    if not REPORTS.is_dir():
        return None
    cands: list[Path] = []
    for p in REPORTS.iterdir():
        if not p.is_dir():
            continue
        if (p / STATE_NAME).is_file() or (p / "manifest.json").is_file():
            cands.append(p)
    if not cands:
        return None
    return sorted(cands, key=lambda p: p.stat().st_mtime, reverse=True)[0]


def sync_from_manifest(state: dict[str, Any], report_dir: Path) -> dict[str, Any]:
    man = report_dir / "manifest.json"
    if not man.is_file():
        return state
    try:
        data = json.loads(man.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return state
    stages = data.get("stages") or {}
    mapping = {
        "integration": "integration",
        "system_tests": "system_tests",
        "stress_rss": "stress_rss",
        "bench_com": "bench_com",
        "offline_matrix": "offline_matrix",
        "daemon_matrix": "daemon_matrix",
        "ixfr_e2e": "ixfr_e2e",
        "ui_e2e": "ui_e2e",
        "mtl_interop": "mtl_interop",
    }
    for mid, sid in mapping.items():
        info = stages.get(mid)
        if not isinstance(info, dict):
            continue
        try:
            step = find_step(state, sid)
        except KeyError:
            continue
        st = info.get("status")
        if st in ("passed", "failed", "skipped"):
            step["status"] = st
            if info.get("duration_s") is not None:
                step["duration_s"] = info["duration_s"]
            if info.get("started_at"):
                step["started_at"] = info["started_at"]
            if info.get("ended_at"):
                step["ended_at"] = info["ended_at"]
            if info.get("note"):
                step["note"] = info["note"]
    state["updated_at"] = utc_now()
    return state


def ensure_state_for_resume(
    report_dir: Path,
    version: str | None,
    *,
    ixfr: bool,
    ui_e2e: bool,
    mtl: bool,
    auto_approve: bool,
) -> dict[str, Any]:
    path = state_path(report_dir)
    if path.is_file():
        state = load_state(report_dir)
        state["partial_or_resume"] = True
        state["clean_full_run"] = False
        state["flags"]["clean_start"] = False
        if version:
            ver = version[1:] if version.startswith("v") else version
            state["version"] = ver
            state["tag"] = f"v{ver}"
        state["flags"]["auto_approve"] = auto_approve
        if ixfr:
            find_step(state, "ixfr_e2e")["enabled"] = True
            if find_step(state, "ixfr_e2e")["status"] == "skipped":
                find_step(state, "ixfr_e2e")["status"] = "pending"
        if ui_e2e:
            # Older stamps may lack the step; add it when enabling mid-run.
            try:
                step = find_step(state, "ui_e2e")
            except KeyError:
                step = empty_step("ui_e2e", enabled=True)
                # Insert before mtl_interop when present.
                ids = [s["id"] for s in state["steps"]]
                if "mtl_interop" in ids:
                    state["steps"].insert(ids.index("mtl_interop"), step)
                else:
                    state["steps"].append(step)
            else:
                step["enabled"] = True
                if step["status"] == "skipped":
                    step["status"] = "pending"
            state["flags"]["ui_e2e"] = True
        if mtl:
            find_step(state, "mtl_interop")["enabled"] = True
            if find_step(state, "mtl_interop")["status"] == "skipped":
                find_step(state, "mtl_interop")["status"] = "pending"
        sync_from_manifest(state, report_dir)
        for step in state["steps"]:
            if step["status"] == "failed":
                step["status"] = "pending"
                step["note"] = "retry after resume"
                step["started_at"] = None
                step["ended_at"] = None
                step["duration_s"] = None
            if step["id"] in CUT_STEPS and step["status"] != "passed":
                step["status"] = "blocked"
                step["note"] = "cut blocked until clean full run"
        save_state(report_dir, state)
        return state
    if not version:
        raise SystemExit("--version required when creating state for a stamp without do-release-state.json")
    return new_state(
        report_dir,
        version,
        ixfr=ixfr,
        ui_e2e=ui_e2e,
        mtl=mtl,
        auto_approve=auto_approve,
        clean=False,
    )


def cmd_init(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    new_state(
        report_dir,
        args.version,
        ixfr=args.ixfr,
        ui_e2e=args.ui_e2e,
        mtl=args.mtl,
        auto_approve=args.auto_approve,
        clean=not args.resume_marker,
    )
    print(state_path(report_dir))
    return 0


def cmd_ensure_resume(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    ensure_state_for_resume(
        report_dir,
        args.version,
        ixfr=args.ixfr,
        ui_e2e=args.ui_e2e,
        mtl=args.mtl,
        auto_approve=args.auto_approve,
    )
    print(state_path(report_dir))
    return 0


def cmd_set(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    state = load_state(report_dir)
    mark_unclean = bool(args.unclean)
    if args.status == "skipped" and args.step in REQUIRED_EVIDENCE:
        mark_unclean = True
    set_step_status(
        state,
        args.step,
        args.status,
        note=args.note,
        log=args.log,
        mark_unclean=mark_unclean,
    )
    if args.status == "passed" and args.step in (*REQUIRED_EVIDENCE, "clean_gate"):
        recompute_clean_full_run(state)
    if args.step == "clean_gate" and args.status == "passed":
        ok, msg = cut_allowed(state, report_dir)
        if not ok:
            set_step_status(state, "clean_gate", "failed", note=msg)
            save_state(report_dir, state)
            print(msg, file=sys.stderr)
            return 1
        state["clean_full_run"] = True
        # Unblock cut steps
        for step in state["steps"]:
            if step["id"] in CUT_STEPS and step["status"] == "blocked":
                step["status"] = "pending"
                step["note"] = None
    save_state(report_dir, state)
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    state = load_state(report_dir)
    if args.field == "json":
        print(json.dumps(state, indent=2))
        return 0
    if args.field == "tag":
        print(state["tag"])
        return 0
    if args.field == "version":
        print(state["version"])
        return 0
    if args.field == "clean_full_run":
        print("1" if state.get("clean_full_run") else "0")
        return 0
    if args.field == "partial":
        print("1" if state.get("partial_or_resume") else "0")
        return 0
    if args.field == "eta":
        rem, src = remaining_eta_s(state)
        print(f"{fmt_duration(rem)}\t{src}")
        return 0
    if args.field == "cut_allowed":
        ok, msg = cut_allowed(state, report_dir)
        print("1" if ok else "0")
        print(msg, file=sys.stderr if not ok else sys.stdout)
        return 0 if ok else 1
    if args.field == "step_status":
        print(find_step(state, args.step)["status"])
        return 0
    if args.field == "next":
        for step in state["steps"]:
            if not step.get("enabled", True):
                continue
            if step["status"] in ("pending", "failed"):
                print(step["id"])
                return 0
        print("")
        return 0
    raise SystemExit(f"unknown field {args.field}")


def cmd_sync(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    state = load_state(report_dir)
    sync_from_manifest(state, report_dir)
    save_state(report_dir, state)
    print(state_path(report_dir))
    return 0


def cmd_find_resume(_: argparse.Namespace) -> int:
    p = newest_resume_dir()
    print(str(p) if p else "")
    return 0


def cmd_stamp(_: argparse.Namespace) -> int:
    print(stamp_now())
    return 0


def cmd_selftest(_: argparse.Namespace) -> int:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        rd = Path(td)
        st = new_state(rd, "v9.9.9", ixfr=False, ui_e2e=False, mtl=False, clean=True)
        assert st["partial_or_resume"] is False
        for sid in REQUIRED_EVIDENCE:
            set_step_status(st, sid, "running")
            set_step_status(st, sid, "passed")
        assert recompute_clean_full_run(st)
        (rd / "perf-baseline.json").write_text(
            json.dumps({"schema": 2, "version": "9.9.9"}), encoding="utf-8"
        )
        ok, _ = cut_allowed(st, rd)
        assert ok, _
        st["partial_or_resume"] = True
        st["clean_full_run"] = False
        ok, msg = cut_allowed(st, rd)
        assert not ok
        assert "blocked" in msg.lower() or "Resume" in msg
        rem, src = remaining_eta_s(st)
        assert isinstance(rem, int)
        assert src in ("budget", "historical")
        print("selftest ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init")
    p.add_argument("--report-dir", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--ixfr", action="store_true")
    p.add_argument("--ui-e2e", action="store_true")
    p.add_argument("--mtl", action="store_true")
    p.add_argument("--auto-approve", action="store_true")
    p.add_argument("--resume-marker", action="store_true")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("ensure-resume")
    p.add_argument("--report-dir", required=True)
    p.add_argument("--version")
    p.add_argument("--ixfr", action="store_true")
    p.add_argument("--ui-e2e", action="store_true")
    p.add_argument("--mtl", action="store_true")
    p.add_argument("--auto-approve", action="store_true")
    p.set_defaults(func=cmd_ensure_resume)

    p = sub.add_parser("set")
    p.add_argument("--report-dir", required=True)
    p.add_argument("--step", required=True)
    p.add_argument("--status", required=True)
    p.add_argument("--note")
    p.add_argument("--log")
    p.add_argument("--unclean", action="store_true")
    p.set_defaults(func=cmd_set)

    p = sub.add_parser("get")
    p.add_argument("--report-dir", required=True)
    p.add_argument("--field", required=True)
    p.add_argument("--step")
    p.set_defaults(func=cmd_get)

    p = sub.add_parser("sync")
    p.add_argument("--report-dir", required=True)
    p.set_defaults(func=cmd_sync)

    p = sub.add_parser("find-resume")
    p.set_defaults(func=cmd_find_resume)

    p = sub.add_parser("stamp")
    p.set_defaults(func=cmd_stamp)

    p = sub.add_parser("selftest")
    p.set_defaults(func=cmd_selftest)

    args = ap.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
