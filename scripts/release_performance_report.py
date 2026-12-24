#!/usr/bin/env python3
"""Assemble a release performance & compliance PDF (never commit the output).

Writes a professional HTML scorecard + PDF under tmp/release-reports/<stamp>/
(gitignored). PDF via Google Chrome headless (fallback: pandoc/xelatex).
"""

from __future__ import annotations

import argparse
import html
import json
import os
import platform
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from shutil import which


ROOT = Path(__file__).resolve().parents[1]
BASELINES_DIR = ROOT / "release-baselines"

# Regression thresholds vs previous release baseline.
RSS_REGRESS_FAIL = 0.50  # +50% peak RSS
WALL_REGRESS_FAIL = 0.50  # +50% wall time
RSS_REGRESS_WARN = 0.05
WALL_REGRESS_WARN = 0.08

# Brand palette (avoid purple/cream AI clichés; dark navy + teal + coral).
C_BG = "#0b1220"
C_CARD = "#121a2b"
C_INK = "#e8eef7"
C_MUTED = "#93a4bd"
C_LINE = "#243149"
C_TEAL = "#2dd4bf"
C_PASS = "#22c55e"
C_FAIL = "#ef4444"
C_WARN = "#f59e0b"
C_ACCENT = "#38bdf8"
C_BAR_ACTUAL = "#38bdf8"
C_BAR_LIMIT = "#64748b"


@dataclass
class Check:
    name: str
    status: str  # pass | fail | skip | info
    requirement: str
    actual: str
    notes: str = ""


@dataclass
class Evidence:
    gates: dict | None = None
    integration: dict | None = None
    com_meas: dict | None = None
    com_run: Path | None = None
    stress_cases: list[dict] = field(default_factory=list)
    stress_passed: bool | None = None
    inline: list[dict] = field(default_factory=list)
    ixfr_e2e: dict | None = None
    offline_matrix: dict | None = None
    daemon_matrix: dict | None = None
    checks: list[Check] = field(default_factory=list)


def git_describe() -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def git_full_sha() -> str | None:
    try:
        return subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def _semver_key(path: Path) -> tuple:
    """Parse vX.Y.Z.json → sortable (major, minor, patch, suffix)."""
    stem = path.stem  # v0.5.2 or v0.5.2-rc.1
    if stem.startswith("v"):
        stem = stem[1:]
    parts = stem.split("-", 1)
    nums = parts[0].split(".")
    try:
        maj = int(nums[0]) if len(nums) > 0 else 0
        minor = int(nums[1]) if len(nums) > 1 else 0
        patch = int(nums[2]) if len(nums) > 2 else 0
    except ValueError:
        return (0, 0, 0, stem)
    suffix = parts[1] if len(parts) > 1 else ""
    # Release candidates sort before the final: rc < "" via (0,s) vs (1,"")
    return (maj, minor, patch, (0, suffix) if suffix else (1, ""))


def list_baselines() -> list[Path]:
    if not BASELINES_DIR.is_dir():
        return []
    return sorted(BASELINES_DIR.glob("v*.json"), key=_semver_key)


def resolve_baseline(spec: str | None) -> Path | None:
    """Resolve --baseline to a JSON path.

    Accepts a path, ``vX.Y.Z``, ``previous`` / ``latest`` (highest semver under
    release-baselines/), or empty.
    """
    if not spec:
        return None
    if spec in ("previous", "latest"):
        cands = list_baselines()
        return cands[-1] if cands else None
    p = Path(spec)
    if p.is_file():
        return p
    named = BASELINES_DIR / f"{spec}.json"
    if named.is_file():
        return named
    named2 = BASELINES_DIR / spec
    if named2.is_file():
        return named2
    raise FileNotFoundError(f"baseline not found: {spec}")


def load_baseline_history() -> list[dict]:
    """Load committed baselines newest-first for the summary history table."""
    rows: list[dict] = []
    for path in reversed(list_baselines()):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        com = data.get("com") or {}
        rows.append(
            {
                "version": data.get("version") or path.stem.lstrip("v"),
                "git": (data.get("git") or "")[:12],
                "com_wall_ms": com.get("wall_ms"),
                "com_rss": com.get("os_peak_rss_bytes"),
                "path": str(path.relative_to(ROOT)),
            }
        )
    return rows


def extract_perf_snapshot(ev: Evidence) -> dict:
    """Compact metrics for baseline storage / comparison (schema 2)."""
    snap: dict = {
        "schema": 2,
        "git": git_full_sha(),
        "host": None,
        "com": None,
        "stress": [],
        "inline": {},
        "ixfr": None,
        "offline_matrix": [],
        "daemon_matrix": [],
    }
    if ev.com_meas:
        snap["com"] = {
            "wall_ms": _num(ev.com_meas.get("wall_ms")),
            "os_peak_rss_bytes": _num(ev.com_meas.get("os_peak_rss_bytes")),
            "limit_bytes": _num(ev.com_meas.get("limit_bytes")),
        }
    for c in ev.stress_cases:
        if c.get("action") != "sign":
            continue
        snap["stress"].append(
            {
                "denial": c.get("denial"),
                "glue": c.get("glue"),
                "budget": c.get("budget"),
                "wall_ms": _num(c.get("wall_ms")),
                "peak_rss": _num(c.get("peak_rss")),
            }
        )
    for r in ev.inline:
        kind = r.get("bench")
        if not kind:
            continue
        snap["inline"][kind] = {
            k: _num(r.get(k))
            for k in (
                "force_axfr_wall_ms",
                "update_client_p50_ms",
                "update_client_p99_ms",
                "ddns_p99_ms",
                "xfr_ingress_p99_ms",
            )
            if r.get(k) is not None
        }
    if ev.ixfr_e2e and isinstance(ev.ixfr_e2e.get("latency_by_phase"), dict):
        snap["ixfr"] = ev.ixfr_e2e["latency_by_phase"]
    if ev.offline_matrix and isinstance(ev.offline_matrix.get("cells"), list):
        for cell in ev.offline_matrix["cells"]:
            if not cell.get("ok"):
                continue
            snap["offline_matrix"].append(
                {
                    "alg": cell.get("alg"),
                    "denial": cell.get("denial"),
                    "opt_out": cell.get("opt_out"),
                    "owners": cell.get("owners"),
                    "wall_ms": _num(cell.get("wall_ms")),
                    "peak_rss": _num(cell.get("peak_rss")),
                    "owners_per_s": _num(cell.get("owners_per_s")),
                }
            )
    if ev.daemon_matrix and isinstance(ev.daemon_matrix.get("rows"), list):
        for row in ev.daemon_matrix["rows"]:
            snap["daemon_matrix"].append(
                {
                    "alg": row.get("alg"),
                    "profile": row.get("profile"),
                    "target_x": row.get("target_x"),
                    "target_y": row.get("target_y"),
                    "achieved_deltas_per_s": _num(row.get("achieved_deltas_per_s")),
                    "p99_ms": _num(row.get("p99_ms")),
                    "rss_bytes": _num(row.get("rss_bytes")),
                    "verdict": row.get("verdict"),
                }
            )
    return snap


def _num(v) -> float | int | None:
    if v is None:
        return None
    try:
        if isinstance(v, str) and "." in v:
            return float(v)
        return int(v)
    except (TypeError, ValueError):
        try:
            return float(v)
        except (TypeError, ValueError):
            return None


def _delta_status(cur: float | None, base: float | None, *, warn: float, fail: float) -> tuple[str, str]:
    if cur is None or base is None or base == 0:
        return "info", "no baseline value"
    pct = (cur - base) / base
    note = f"{pct:+.1%} vs baseline ({base:g} → {cur:g})"
    if pct >= fail:
        return "fail", note
    if pct >= warn:
        return "info", f"warn {note}"
    return "pass", note


def compare_baseline(ev: Evidence, baseline: dict) -> list[Check]:
    """Emit regression checks against a prior release snapshot."""
    checks: list[Check] = []
    cur = extract_perf_snapshot(ev)
    base_com = baseline.get("com") or {}
    cur_com = cur.get("com") or {}
    if base_com and cur_com:
        st, note = _delta_status(
            cur_com.get("os_peak_rss_bytes"),
            base_com.get("os_peak_rss_bytes"),
            warn=RSS_REGRESS_WARN,
            fail=RSS_REGRESS_FAIL,
        )
        checks.append(
            Check(
                ".com peak RSS vs baseline",
                st,
                f"≤ +{RSS_REGRESS_FAIL:.0%} vs prior release",
                note,
            )
        )
        st, note = _delta_status(
            cur_com.get("wall_ms"),
            base_com.get("wall_ms"),
            warn=WALL_REGRESS_WARN,
            fail=WALL_REGRESS_FAIL,
        )
        checks.append(
            Check(
                ".com wall time vs baseline",
                st,
                f"≤ +{WALL_REGRESS_FAIL:.0%} vs prior release",
                note,
            )
        )
    # Match stress rows by denial/glue/budget
    base_stress = {
        (r.get("denial"), r.get("glue"), r.get("budget")): r
        for r in (baseline.get("stress") or [])
    }
    for row in cur.get("stress") or []:
        key = (row.get("denial"), row.get("glue"), row.get("budget"))
        b = base_stress.get(key)
        if not b:
            continue
        label = f"Stress {key[0]}/glue={key[1]} @{key[2]} vs baseline"
        st, note = _delta_status(
            row.get("peak_rss"),
            b.get("peak_rss"),
            warn=RSS_REGRESS_WARN,
            fail=RSS_REGRESS_FAIL,
        )
        checks.append(Check(f"{label} RSS", st, f"≤ +{RSS_REGRESS_FAIL:.0%}", note))
        st, note = _delta_status(
            row.get("wall_ms"),
            b.get("wall_ms"),
            warn=WALL_REGRESS_WARN,
            fail=WALL_REGRESS_FAIL,
        )
        checks.append(Check(f"{label} wall", st, f"≤ +{WALL_REGRESS_FAIL:.0%}", note))

    # Headline offline matrix cell: alg 13 × nsec3optout (any owners in both).
    def _off_key(r: dict) -> tuple:
        return (r.get("alg"), r.get("denial"), bool(r.get("opt_out")))

    base_off = {_off_key(r): r for r in (baseline.get("offline_matrix") or [])}
    for row in cur.get("offline_matrix") or []:
        if row.get("alg") != 13 or row.get("denial") != "nsec3optout":
            continue
        b = base_off.get(_off_key(row))
        if not b:
            checks.append(
                Check(
                    "Offline matrix alg13/nsec3optout vs baseline",
                    "info",
                    "headline cell present in prior baseline",
                    "no baseline value (first schema-2 seed)",
                )
            )
            continue
        st, note = _delta_status(
            row.get("peak_rss"),
            b.get("peak_rss"),
            warn=RSS_REGRESS_WARN,
            fail=RSS_REGRESS_FAIL,
        )
        checks.append(
            Check(
                "Offline matrix alg13/nsec3optout RSS vs baseline",
                st,
                f"≤ +{RSS_REGRESS_FAIL:.0%}",
                note,
            )
        )
        st, note = _delta_status(
            row.get("wall_ms"),
            b.get("wall_ms"),
            warn=WALL_REGRESS_WARN,
            fail=WALL_REGRESS_FAIL,
        )
        checks.append(
            Check(
                "Offline matrix alg13/nsec3optout wall vs baseline",
                st,
                f"≤ +{WALL_REGRESS_FAIL:.0%}",
                note,
            )
        )
        break

    # Headline daemon cell: alg 13 × profile release × p99_ms
    base_dae = {
        (r.get("alg"), r.get("profile")): r
        for r in (baseline.get("daemon_matrix") or [])
    }
    for row in cur.get("daemon_matrix") or []:
        if row.get("alg") != 13 or row.get("profile") != "release":
            continue
        b = base_dae.get((13, "release"))
        if not b:
            checks.append(
                Check(
                    "Daemon matrix alg13/release p99 vs baseline",
                    "info",
                    "headline cell present in prior baseline",
                    "no baseline value (first schema-2 seed)",
                )
            )
            continue
        st, note = _delta_status(
            row.get("p99_ms"),
            b.get("p99_ms"),
            warn=WALL_REGRESS_WARN,
            fail=WALL_REGRESS_FAIL,
        )
        checks.append(
            Check(
                "Daemon matrix alg13/release p99 vs baseline",
                st,
                f"≤ +{WALL_REGRESS_FAIL:.0%}",
                note,
            )
        )
        break
    return checks


def _fmt_bytes(n) -> str:
    if n is None:
        return "—"
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "—"
    for unit, div in (("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024)):
        if n >= div:
            return f"{n / div:.2f} {unit}"
    return f"{int(n)} B"


def _fmt_ms(n) -> str:
    if n is None:
        return "—"
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "—"
    if n >= 60_000:
        return f"{n / 60_000:.1f} min"
    if n >= 1000:
        return f"{n / 1000:.1f} s"
    return f"{n:.0f} ms"


def write_summary_md(
    path: Path,
    ev: Evidence,
    *,
    verdict: str,
    baseline_path: Path | None,
) -> None:
    lines = [
        "# Release performance and compliance summary",
        "",
        f"**Verdict:** {verdict}",
        f"**Git:** `{git_describe()}`",
        f"**Binary:** {binary_version()}",
        "",
        "## Checklist",
        "",
        "| Status | Check | Requirement | Actual |",
        "|--------|-------|-------------|--------|",
    ]
    for c in ev.checks:
        icon = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP", "info": "INFO"}.get(
            c.status, c.status
        )
        lines.append(
            f"| {icon} | {c.name} | {c.requirement} | {c.actual} |"
        )
    lines += ["", "## Evidence", ""]
    if ev.gates:
        lines.append("- gates.json stages present")
    man = Path(path).parent / "manifest.json"
    if man.is_file():
        lines.append("- manifest.json present")
    if baseline_path:
        try:
            rel = baseline_path.relative_to(ROOT)
        except ValueError:
            rel = baseline_path
        lines.append(f"- baseline: `{rel}`")

    # Current run snapshot + committed history
    snap = extract_perf_snapshot(ev)
    cur_com = snap.get("com") or {}
    history = load_baseline_history()
    lines += [
        "",
        "## Performance history",
        "",
        "Committed baselines under `release-baselines/` (newest first), plus this run:",
        "",
        "| Version | Git | .com wall | .com peak RSS |",
        "|---------|-----|-----------|---------------|",
        (
            f"| *(this run)* | `{(git_full_sha() or '—')[:12]}` | "
            f"{_fmt_ms(cur_com.get('wall_ms'))} | {_fmt_bytes(cur_com.get('os_peak_rss_bytes'))} |"
        ),
    ]
    for row in history:
        lines.append(
            f"| v{row['version']} | `{row['git'] or '—'}` | "
            f"{_fmt_ms(row['com_wall_ms'])} | {_fmt_bytes(row['com_rss'])} |"
        )
    if not history:
        lines.append("| — | — | *(no committed baselines yet)* | — |")

    # Stage durations from manifest
    if man.is_file():
        try:
            mdata = json.loads(man.read_text(encoding="utf-8"))
            stages = mdata.get("stages") or {}
            timed = [
                (name, info)
                for name, info in stages.items()
                if isinstance(info, dict) and info.get("duration_s") is not None
            ]
            if timed:
                lines += [
                    "",
                    "## Stage durations",
                    "",
                    "| Stage | Status | Duration |",
                    "|-------|--------|----------|",
                ]
                total = 0.0
                for name, info in timed:
                    dur = float(info["duration_s"])
                    total += dur
                    lines.append(
                        f"| {name} | {info.get('status', '—')} | {_fmt_ms(dur * 1000)} |"
                    )
                lines.append(f"| **total (timed)** | — | {_fmt_ms(total * 1000)} |")
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass

    # Offline / daemon matrix tables
    if ev.offline_matrix and isinstance(ev.offline_matrix.get("cells"), list):
        lines += [
            "",
            "## Offline alg × denial matrix",
            "",
            f"owners={ev.offline_matrix.get('config', {}).get('owners', '—')} "
            f"secure_frac={ev.offline_matrix.get('config', {}).get('secure_frac', '—')}",
            "",
            "| Alg | Denial | Wall | Peak RSS | owners/s | OK |",
            "|-----|--------|------|----------|----------|----|",
        ]
        for cell in ev.offline_matrix["cells"]:
            lines.append(
                f"| {cell.get('alg')} | {cell.get('denial')} | "
                f"{_fmt_ms(cell.get('wall_ms'))} | {_fmt_bytes(cell.get('peak_rss'))} | "
                f"{cell.get('owners_per_s') if cell.get('owners_per_s') is not None else '—'} | "
                f"{'yes' if cell.get('ok') else 'no'} |"
            )

    if ev.daemon_matrix and isinstance(ev.daemon_matrix.get("rows"), list):
        lines += [
            "",
            "## Daemon paced NOTIFY/UPDATE matrix",
            "",
            "Release profile default: **X=10 deltas/s**, **Y=32 RR/delta**, 60s.",
            "",
            "| Alg | Profile | X | Y | Achieved/s | p99 | RSS | Verdict |",
            "|-----|---------|---|---|------------|-----|-----|---------|",
        ]
        for row in ev.daemon_matrix["rows"]:
            lines.append(
                f"| {row.get('alg')} | {row.get('profile')} | "
                f"{row.get('target_x')} | {row.get('target_y')} | "
                f"{row.get('achieved_deltas_per_s')} | {_fmt_ms(row.get('p99_ms'))} | "
                f"{_fmt_bytes(row.get('rss_bytes'))} | {row.get('verdict')} |"
            )

    lines += [
        "",
        "## Notes",
        "",
        "- Peak RSS is the hard memory gate; wall times are compared to baseline when provided.",
        "- Offline/daemon matrix headline cells (alg 13) regress against prior schema-2 baselines; "
        "other cells are recorded only.",
        "- Do not commit files under `tmp/release-reports/`.",
        "- **Before tag:** `./scripts/install_release_baseline.sh vX.Y.Z <report-dir>/perf-baseline.json` "
        "and commit `release-baselines/vX.Y.Z.json` with the version bump.",
        "- **After GitHub Release exists:** `./scripts/attach_release_report.sh vX.Y.Z <report-dir>` "
        "(uploads the zip asset; baseline should already be in git).",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def binary_version() -> str:
    bin_path = ROOT / "target" / "release" / "dwg-dnssec-signer"
    if not bin_path.is_file():
        return "not built"
    try:
        return subprocess.check_output([str(bin_path), "--version"], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        return bin_path.name


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def parse_measurement(path: Path) -> dict:
    text = path.read_text(encoding="ascii", errors="replace").strip()
    out: dict = {"path": str(path), "raw": text}
    for part in text.split():
        if "=" in part:
            k, _, v = part.partition("=")
            out[k] = v
    return out


def latest_com_run() -> Path | None:
    bench = ROOT / "tmp" / "bench"
    if not bench.is_dir():
        return None
    runs = sorted(
        (p for p in bench.iterdir() if p.is_dir() and p.name.startswith("com.")),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for run in runs:
        if (run / "measurement.log").is_file():
            return run
    return None


def latest_ixfr_e2e_report() -> dict | None:
    root = ROOT / "tmp" / "ixfr-e2e-stress"
    if not root.is_dir():
        return None
    reports = sorted(
        root.glob("*/report.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for path in reports:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        data["_path"] = str(path)
        return data
    return None


def collect_inline_reports(limit_per_bench: int = 1) -> list[dict]:
    root = ROOT / "demo" / "tmp" / "bench"
    if not root.is_dir():
        return []
    by_kind: dict[str, list[tuple[float, Path]]] = {}
    for report in root.glob("*/report.json"):
        try:
            data = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        kind = data.get("bench", report.parent.name)
        by_kind.setdefault(kind, []).append((report.stat().st_mtime, report))
    out: list[dict] = []
    for kind, items in sorted(by_kind.items()):
        items.sort(reverse=True)
        for _, path in items[:limit_per_bench]:
            data = json.loads(path.read_text(encoding="utf-8"))
            data["_path"] = str(path)
            data["_mtime"] = datetime.fromtimestamp(
                path.stat().st_mtime, tz=timezone.utc
            ).isoformat()
            out.append(data)
    return out


def load_gates_summary(run_dir: Path) -> dict | None:
    path = run_dir / "gates.json"
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return None


def parse_stress_log(path: Path) -> tuple[list[dict], bool | None]:
    """Parse stress_rss.py tee log into per-action measurement rows."""
    if not path.is_file():
        return [], None
    text = path.read_text(encoding="utf-8", errors="replace")
    cases: list[dict] = []
    context = {"denial": "?", "glue": "?", "owners": "?", "action": "?", "budget": "?"}
    passed: bool | None = None
    for line in text.splitlines():
        if line.startswith("denial="):
            parts = dict(p.split("=", 1) for p in line.split() if "=" in p)
            context["denial"] = parts.get("denial", "?")
            context["glue"] = parts.get("glue", "?")
            context["owners"] = parts.get("owners", "?")
        elif line.startswith("sign budget=") or line.startswith("verify budget="):
            action, _, rest = line.partition(" ")
            context["action"] = action
            context["budget"] = rest.split("=", 1)[-1].strip()
        elif line.startswith("exit="):
            meas = {}
            for part in line.split():
                if "=" in part:
                    k, _, v = part.partition("=")
                    meas[k] = v
            row = {
                **context,
                **meas,
                "peak_rss": int(meas.get("os_peak_rss_bytes", 0) or 0),
                "limit": int(meas.get("limit_bytes", 0) or 0),
                "wall_ms": int(meas.get("wall_ms", 0) or 0),
                "ok": meas.get("exit") == "0"
                and (
                    int(meas.get("os_peak_rss_bytes", 0) or 0)
                    <= int(meas.get("limit_bytes", 0) or 0)
                    if meas.get("limit_bytes")
                    else meas.get("exit") == "0"
                ),
            }
            cases.append(row)
        elif line.startswith("PASS:"):
            passed = True
        elif line.startswith("FAIL:"):
            passed = False
    if passed is None and cases:
        passed = all(c.get("ok") for c in cases)
    return cases, passed


def fmt_bytes(n: int | float | str | None) -> str:
    if n is None or n == "":
        return "n/a"
    try:
        v = float(n)
    except (TypeError, ValueError):
        return str(n)
    for unit, div in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if v >= div:
            return f"{v / div:.2f} {unit}"
    return f"{int(v)} B"


def fmt_ms(n) -> str:
    if n is None:
        return "n/a"
    try:
        v = float(n)
    except (TypeError, ValueError):
        return str(n)
    if v >= 60_000:
        return f"{v / 60_000:.2f} min"
    if v >= 1000:
        return f"{v / 1000:.2f} s"
    return f"{int(v)} ms"


def esc(s: object) -> str:
    return html.escape(str(s), quote=True)


def status_icon(status: str) -> str:
    if status == "pass":
        return f'<span class="mark pass" title="PASS">&#10003;</span>'
    if status == "fail":
        return f'<span class="mark fail" title="FAIL">&#10007;</span>'
    if status == "skip":
        return f'<span class="mark skip" title="N/A">&#8212;</span>'
    return f'<span class="mark info" title="Info">&#8505;</span>'


def build_checks(ev: Evidence) -> list[Check]:
    checks: list[Check] = []

    integration_status = None
    if ev.gates and ev.gates.get("integration_status"):
        integration_status = ev.gates["integration_status"]
    elif isinstance(ev.integration, dict) and ev.integration.get("skipped"):
        integration_status = "skipped"
    elif ev.gates and "integration_passed" in ev.gates:
        integration_status = "passed" if ev.gates["integration_passed"] else "failed"
    elif isinstance(ev.integration, dict) and "passed" in ev.integration:
        integration_status = "passed" if ev.integration.get("passed") else "failed"

    if integration_status == "passed":
        checks.append(
            Check(
                "Cargo integration (inline + ZSK + parent-roll)",
                "pass",
                "inline serve/XFR, ZSK rolls, KSK/CSK parent-roll E2E",
                "release_integration.sh PASS",
            )
        )
    elif integration_status == "failed":
        checks.append(
            Check(
                "Cargo integration (inline + ZSK + parent-roll)",
                "fail",
                "inline serve/XFR, ZSK rolls, KSK/CSK parent-roll E2E",
                "release_integration.sh failed — see integration.log",
            )
        )
    elif integration_status == "skipped":
        checks.append(
            Check(
                "Cargo integration (inline + ZSK + parent-roll)",
                "skip",
                "inline serve/XFR, ZSK rolls, KSK/CSK parent-roll E2E",
                "SKIP_INTEGRATION=1 — not tag-ready",
            )
        )
    else:
        checks.append(
            Check(
                "Cargo integration (inline + ZSK + parent-roll)",
                "skip",
                "inline serve/XFR, ZSK rolls, KSK/CSK parent-roll E2E",
                "No integration result — run release_integration.sh / --run-gates",
            )
        )

    systest_status = None
    if ev.gates and ev.gates.get("system_tests_status"):
        systest_status = ev.gates["system_tests_status"]
    elif ev.gates and "system_tests_passed" in ev.gates:
        systest_status = "passed" if ev.gates["system_tests_passed"] else "failed"
    if systest_status == "passed":
        checks.append(
            Check(
                "Container system tests",
                "pass",
                "Small-zone BIND/ldns + XFR E2E in the systest image",
                "run_system_tests.sh PASS",
            )
        )
    elif systest_status == "failed":
        checks.append(
            Check(
                "Container system tests",
                "fail",
                "Small-zone BIND/ldns + XFR E2E in the systest image",
                "run_system_tests.sh failed — see system_tests.log",
            )
        )
    elif systest_status == "skipped":
        checks.append(
            Check(
                "Container system tests",
                "skip",
                "Small-zone BIND/ldns + XFR E2E in the systest image",
                "SKIP_SYSTEM_TESTS=1 — not tag-ready",
            )
        )
    else:
        checks.append(
            Check(
                "Container system tests",
                "skip",
                "Small-zone BIND/ldns + XFR E2E in the systest image",
                "No system_tests result — run run_system_tests.sh / --run-gates",
            )
        )

    stress_ok = ev.stress_passed
    if ev.gates and "stress_passed" in ev.gates:
        stress_ok = ev.gates["stress_passed"]
    if stress_ok is True:
        checks.append(
            Check(
                "RSS stress (6M owners)",
                "pass",
                "Sign+verify at 4 GiB and 1 GiB; byte parity",
                "All cases within RSS; outputs matched",
            )
        )
    elif stress_ok is False:
        checks.append(
            Check(
                "RSS stress (6M owners)",
                "fail",
                "Sign+verify at 4 GiB and 1 GiB; byte parity",
                "Gate failed — see stress_rss.log",
            )
        )
    else:
        checks.append(
            Check(
                "RSS stress (6M owners)",
                "skip",
                "Sign+verify at 4 GiB and 1 GiB; byte parity",
                "No stress log in this report run",
            )
        )

    # Per stress sign row RSS
    for c in ev.stress_cases:
        if c.get("action") != "sign":
            continue
        label = (
            f"Stress sign {c.get('denial')}/glue={c.get('glue')} "
            f"@ {c.get('budget')}"
        )
        req = f"Peak RSS ≤ {fmt_bytes(c.get('limit'))}"
        act = f"{fmt_bytes(c.get('peak_rss'))} in {fmt_ms(c.get('wall_ms'))}"
        checks.append(
            Check(label, "pass" if c.get("ok") else "fail", req, act)
        )

    com_ok = None
    if ev.gates and "com_passed" in ev.gates:
        com_ok = ev.gates["com_passed"]
    if ev.com_meas:
        peak = int(ev.com_meas.get("os_peak_rss_bytes", 0) or 0)
        limit = int(ev.com_meas.get("limit_bytes", 8 << 30) or (8 << 30))
        wall = ev.com_meas.get("wall_ms")
        rss_pass = peak > 0 and peak <= limit and ev.com_meas.get("exit") == "0"
        if com_ok is None:
            com_ok = rss_pass
        checks.append(
            Check(
                ".com NSEC3 opt-out (alg 13, 16 threads)",
                "pass" if rss_pass else "fail",
                f"Peak RSS ≤ {fmt_bytes(limit)}",
                f"{fmt_bytes(peak)} peak; wall {fmt_ms(wall)}",
                "Wall time informational; RSS is the hard gate",
            )
        )
    elif com_ok is True:
        checks.append(
            Check(
                ".com NSEC3 opt-out (alg 13, 16 threads)",
                "pass",
                "Peak RSS ≤ 8 GiB",
                "bench_com.sh reported PASS (measurement not attached)",
            )
        )
    elif com_ok is False:
        checks.append(
            Check(
                ".com NSEC3 opt-out (alg 13, 16 threads)",
                "fail",
                "Peak RSS ≤ 8 GiB",
                "bench_com.sh failed",
            )
        )
    else:
        checks.append(
            Check(
                ".com NSEC3 opt-out (alg 13, 16 threads)",
                "skip",
                "Peak RSS ≤ 8 GiB",
                "No measurement.log — run bench_com.sh / --run-gates",
            )
        )

    by = {r.get("bench"): r for r in ev.inline}
    if "signing-speed" in by:
        r = by["signing-speed"]
        ok = bool(r.get("force_axfr_ok"))
        checks.append(
            Check(
                "Inline force AXFR (bench-01)",
                "pass" if ok else "fail",
                "Upstream AXFR refresh completes",
                f"wall {fmt_ms(r.get('force_axfr_wall_ms'))}",
            )
        )
        checks.append(
            Check(
                "Inline DDNS latency (bench-01)",
                "info",
                "Informational (no hard SLO)",
                f"p50 {fmt_ms(r.get('update_client_p50_ms'))} / "
                f"p99 {fmt_ms(r.get('update_client_p99_ms'))}",
            )
        )
    else:
        checks.append(
            Check(
                "Inline signing-speed (bench-01)",
                "skip",
                "Force AXFR + DDNS latency",
                "Not included — pass --include-inline after benches",
            )
        )

    if "update-handling" in by:
        r = by["update-handling"]
        ok = r.get("ddns_fails", 1) == 0 and r.get("xfr_fails", 1) == 0
        checks.append(
            Check(
                "Inline update handling (bench-02)",
                "pass" if ok else "fail",
                "DDNS batches + primary XFR with zero failures",
                f"DDNS p99 {fmt_ms(r.get('ddns_p99_ms'))}; "
                f"XFR p99 {fmt_ms(r.get('xfr_ingress_p99_ms'))}; "
                f"fails ddns={r.get('ddns_fails')} xfr={r.get('xfr_fails')}",
            )
        )
    else:
        checks.append(
            Check(
                "Inline update handling (bench-02)",
                "skip",
                "DDNS batches + primary XFR with zero failures",
                "Not included",
            )
        )

    if "rapid-correctness" in by:
        r = by["rapid-correctness"]
        ok = bool(r.get("passed")) or (
            r.get("verify_fails", 1) == 0
            and r.get("presence_fails", 1) == 0
            and r.get("cycles_ok") == r.get("cycles")
        )
        checks.append(
            Check(
                "Inline rapid correctness (bench-03)",
                "pass" if ok else "fail",
                "dnssec-verify + presence each overlap cycle",
                f"{r.get('cycles_ok')}/{r.get('cycles')} ok; "
                f"verify_fails={r.get('verify_fails')}; "
                f"presence_fails={r.get('presence_fails')}",
            )
        )
    else:
        checks.append(
            Check(
                "Inline rapid correctness (bench-03)",
                "skip",
                "dnssec-verify + presence each overlap cycle",
                "Not included",
            )
        )

    if ev.ixfr_e2e:
        r = ev.ixfr_e2e
        broke = bool(r.get("broke"))
        lat = r.get("latency_by_phase") or {}
        parts = []
        for phase, st in sorted(lat.items()):
            if st:
                parts.append(
                    f"{phase}: p50={fmt_ms(st.get('p50_ms'))} "
                    f"p99={fmt_ms(st.get('p99_ms'))} n={st.get('n')}"
                )
        detail = "; ".join(parts) if parts else f"{r.get('samples', 0)} samples"
        if broke:
            br = r.get("break") or {}
            waived = bool(r.get("allow_break"))
            checks.append(
                Check(
                    "IXFR E2E pipeline stress",
                    "info" if waived else "fail",
                    "Complete phases without break (BREAK fails harness)",
                    f"BREAK [{br.get('reason')}]: {br.get('detail')} — {detail}"
                    + (" [waived allow_break]" if waived else ""),
                    f"max_inflight={r.get('max_inflight_seen')} "
                    f"lag_peak={r.get('distribution_lag_peak')}",
                )
            )
        else:
            checks.append(
                Check(
                    "IXFR E2E pipeline stress",
                    "pass",
                    "Complete rapid+grow+mixed without break",
                    detail,
                    f"max_inflight={r.get('max_inflight_seen')} "
                    f"lag_peak={r.get('distribution_lag_peak')}",
                )
            )
    else:
        checks.append(
            Check(
                "IXFR E2E pipeline stress",
                "skip",
                "Primary→signer→distribution E2E under overlap + growing batches",
                "No tmp/ixfr-e2e-stress/*/report.json — run ixfr_e2e_stress.py",
            )
        )

    if ev.offline_matrix:
        n = len(ev.offline_matrix.get("cells") or [])
        failed = int(ev.offline_matrix.get("failed") or 0)
        ok = bool(ev.offline_matrix.get("ok"))
        checks.append(
            Check(
                "Offline alg × denial matrix",
                "pass" if ok else "fail",
                "All cells sign under matrix RSS budget",
                f"{n} cells; failed={failed}",
            )
        )
    else:
        checks.append(
            Check(
                "Offline alg × denial matrix",
                "skip",
                "1M owners × algs × nsec/nsec3/opt-out (optional --run-perf-matrix)",
                "offline_matrix.json not in run dir",
            )
        )

    if ev.daemon_matrix:
        hard = int(ev.daemon_matrix.get("hard_fail") or 0)
        soft = int(ev.daemon_matrix.get("soft_fail") or 0)
        passed = int(ev.daemon_matrix.get("passed") or 0)
        ok = bool(ev.daemon_matrix.get("ok"))
        checks.append(
            Check(
                "Daemon paced rate matrix",
                "pass" if ok else "fail",
                "Hard-fail free (soft rate/p99 caps warn only)",
                f"passed={passed} soft_fail={soft} hard_fail={hard}",
            )
        )
    else:
        checks.append(
            Check(
                "Daemon paced rate matrix",
                "skip",
                "Per-alg X deltas/s × Y RR (optional --run-perf-matrix)",
                "daemon_matrix.json not in run dir",
            )
        )

    return checks


def svg_grouped_bars(
    title: str,
    labels: list[str],
    series: list[tuple[str, list[float], str]],
    ylabel: str,
    width: int = 720,
    height: int = 320,
) -> str:
    """Simple grouped bar chart as SVG (no matplotlib)."""
    if not labels or not series:
        return f'<p class="muted">No data for chart: {esc(title)}</p>'
    pad_l, pad_r, pad_t, pad_b = 64, 24, 36, 88
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    n = len(labels)
    g = len(series)
    max_v = max((v for _, vals, _ in series for v in vals), default=1.0) or 1.0
    max_v *= 1.12
    group_w = plot_w / max(n, 1)
    bar_w = group_w * 0.7 / max(g, 1)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'class="chart" role="img" aria-label="{esc(title)}">'
        f'<rect width="100%" height="100%" fill="{C_CARD}" rx="12"/>'
        f'<text x="{pad_l}" y="22" fill="{C_INK}" font-size="14" '
        f'font-family="Segoe UI, Helvetica, Arial, sans-serif" font-weight="600">'
        f"{esc(title)}</text>"
        f'<text x="16" y="{pad_t + plot_h / 2}" fill="{C_MUTED}" font-size="11" '
        f'transform="rotate(-90 16,{pad_t + plot_h / 2})" '
        f'font-family="Segoe UI, Helvetica, Arial, sans-serif">{esc(ylabel)}</text>'
    ]
    # grid
    for i in range(5):
        y = pad_t + plot_h * (1 - i / 4)
        val = max_v * (i / 4)
        parts.append(
            f'<line x1="{pad_l}" y1="{y:.1f}" x2="{width - pad_r}" y2="{y:.1f}" '
            f'stroke="{C_LINE}" stroke-width="1"/>'
            f'<text x="{pad_l - 8}" y="{y + 3:.1f}" fill="{C_MUTED}" font-size="10" '
            f'text-anchor="end" font-family="Segoe UI, Helvetica, Arial, sans-serif">'
            f"{val:.2g}</text>"
        )
    for i, lab in enumerate(labels):
        gx = pad_l + i * group_w + group_w * 0.15
        for si, (_name, vals, color) in enumerate(series):
            v = vals[i] if i < len(vals) else 0.0
            bh = (v / max_v) * plot_h if max_v else 0
            x = gx + si * bar_w
            y = pad_t + plot_h - bh
            parts.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w * 0.9:.1f}" '
                f'height="{bh:.1f}" fill="{color}" rx="3"/>'
            )
        lx = pad_l + i * group_w + group_w / 2
        short = lab if len(lab) <= 18 else lab[:16] + "…"
        parts.append(
            f'<text x="{lx:.1f}" y="{height - 48}" fill="{C_MUTED}" font-size="10" '
            f'text-anchor="middle" transform="rotate(-28 {lx:.1f},{height - 48})" '
            f'font-family="Segoe UI, Helvetica, Arial, sans-serif">{esc(short)}</text>'
        )
    # legend
    lx = pad_l
    for name, _vals, color in series:
        parts.append(
            f'<rect x="{lx}" y="{height - 22}" width="12" height="12" fill="{color}" rx="2"/>'
            f'<text x="{lx + 16}" y="{height - 12}" fill="{C_MUTED}" font-size="11" '
            f'font-family="Segoe UI, Helvetica, Arial, sans-serif">{esc(name)}</text>'
        )
        lx += 18 + len(name) * 7
    parts.append("</svg>")
    return "\n".join(parts)


def svg_headroom_gauge(
    title: str, peak: float, limit: float, width: int = 720, height: int = 160
) -> str:
    if limit <= 0:
        return f'<p class="muted">No RSS limit for: {esc(title)}</p>'
    ratio = min(peak / limit, 1.25)
    ok = peak <= limit
    fill = C_PASS if ok else C_FAIL
    pad = 24
    bar_w = width - 2 * pad
    used_w = min(bar_w, bar_w * (peak / limit))
    return f"""
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" class="chart" role="img">
  <rect width="100%" height="100%" fill="{C_CARD}" rx="12"/>
  <text x="{pad}" y="28" fill="{C_INK}" font-size="14" font-weight="600"
        font-family="Segoe UI, Helvetica, Arial, sans-serif">{esc(title)}</text>
  <text x="{pad}" y="52" fill="{C_MUTED}" font-size="12"
        font-family="Segoe UI, Helvetica, Arial, sans-serif">
    Actual {esc(fmt_bytes(peak))} / limit {esc(fmt_bytes(limit))}
    ({100 * peak / limit:.1f}% of budget) — {"PASS" if ok else "FAIL"}
  </text>
  <rect x="{pad}" y="78" width="{bar_w}" height="28" fill="{C_LINE}" rx="8"/>
  <rect x="{pad}" y="78" width="{used_w:.1f}" height="28" fill="{fill}" rx="8"/>
  <line x1="{pad + bar_w}" y1="72" x2="{pad + bar_w}" y2="114"
        stroke="{C_WARN}" stroke-width="2" stroke-dasharray="4 3"/>
  <text x="{pad + bar_w}" y="128" fill="{C_WARN}" font-size="11" text-anchor="end"
        font-family="Segoe UI, Helvetica, Arial, sans-serif">limit</text>
</svg>
""".strip()


def build_charts(ev: Evidence) -> str:
    chunks: list[str] = []
    if ev.com_meas and ev.com_meas.get("os_peak_rss_bytes"):
        peak = float(ev.com_meas["os_peak_rss_bytes"])
        limit = float(ev.com_meas.get("limit_bytes", 8 << 30))
        chunks.append(
            svg_headroom_gauge(".com peak RSS vs 8 GiB gate", peak, limit)
        )

    sign_rows = [c for c in ev.stress_cases if c.get("action") == "sign"]
    if sign_rows:
        labels = [
            f"{c['denial']}/g={c['glue']}@{c['budget']}" for c in sign_rows
        ]
        peaks = [c["peak_rss"] / (1 << 30) for c in sign_rows]
        limits = [c["limit"] / (1 << 30) for c in sign_rows]
        walls = [c["wall_ms"] / 1000.0 for c in sign_rows]
        chunks.append(
            svg_grouped_bars(
                "Stress sign: peak RSS vs limit (GiB)",
                labels,
                [
                    ("Peak RSS", peaks, C_BAR_ACTUAL),
                    ("Limit", limits, C_BAR_LIMIT),
                ],
                "GiB",
            )
        )
        chunks.append(
            svg_grouped_bars(
                "Stress sign: wall clock (seconds)",
                labels,
                [("Wall", walls, C_TEAL)],
                "seconds",
            )
        )

    by = {r.get("bench"): r for r in ev.inline}
    if "signing-speed" in by or "update-handling" in by:
        labels, p50s, p99s = [], [], []
        if "signing-speed" in by:
            r = by["signing-speed"]
            labels.append("DDNS UPDATE")
            p50s.append(float(r.get("update_client_p50_ms") or 0))
            p99s.append(float(r.get("update_client_p99_ms") or 0))
            labels.append("Force AXFR")
            p50s.append(float(r.get("force_axfr_wall_ms") or 0))
            p99s.append(float(r.get("force_axfr_wall_ms") or 0))
        if "update-handling" in by:
            r = by["update-handling"]
            labels.append("DDNS batch")
            p50s.append(float(r.get("ddns_p50_ms") or 0))
            p99s.append(float(r.get("ddns_p99_ms") or 0))
            labels.append("XFR ingress")
            p50s.append(float(r.get("xfr_ingress_p50_ms") or 0))
            p99s.append(float(r.get("xfr_ingress_p99_ms") or 0))
        chunks.append(
            svg_grouped_bars(
                "Inline latency (ms)",
                labels,
                [
                    ("p50 / wall", p50s, C_BAR_ACTUAL),
                    ("p99 / wall", p99s, C_TEAL),
                ],
                "ms",
            )
        )

    if ev.ixfr_e2e and ev.ixfr_e2e.get("latency_by_phase"):
        labels, p50s, p99s = [], [], []
        for phase, st in sorted(ev.ixfr_e2e["latency_by_phase"].items()):
            if not st:
                continue
            labels.append(phase)
            p50s.append(float(st.get("p50_ms") or 0))
            p99s.append(float(st.get("p99_ms") or 0))
        if labels:
            chunks.append(
                svg_grouped_bars(
                    "IXFR E2E latency by phase (ms)",
                    labels,
                    [
                        ("p50", p50s, C_BAR_ACTUAL),
                        ("p99", p99s, C_TEAL),
                    ],
                    "ms",
                )
            )

    if not chunks:
        return '<p class="muted">No chartable measurements yet. Run gates and/or inline benches.</p>'
    return "\n".join(f'<div class="chart-wrap">{c}</div>' for c in chunks)


def overall_banner(checks: list[Check]) -> tuple[str, str]:
    """Required stages: cargo integration, system tests, RSS stress, .com.

    Any required skip/missing → INCOMPLETE (never PASS). Any fail → FAIL.
    Optional stages (offline matrix, IXFR, MTL) fail the banner when present
    and failed; a skip stays optional.
    """
    if any(c.status == "fail" for c in checks):
        return "FAIL", "fail"

    def is_required(c: Check) -> bool:
        n = c.name.lower()
        return (
            "cargo integration" in n
            or "container system tests" in n
            or "rss stress (6m" in n
            or n.startswith(".com nsec3")
        )

    required = [c for c in checks if is_required(c)]
    if not required:
        return "INCOMPLETE", "warn"
    if any(c.status != "pass" for c in required):
        return "INCOMPLETE", "warn"
    return "PASS", "pass"


def build_html(ev: Evidence, run_dir: Path) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    verdict, verdict_cls = overall_banner(ev.checks)
    n_pass = sum(1 for c in ev.checks if c.status == "pass")
    n_fail = sum(1 for c in ev.checks if c.status == "fail")
    n_skip = sum(1 for c in ev.checks if c.status == "skip")

    rows = []
    for c in ev.checks:
        rows.append(
            "<tr>"
            f"<td class=\"status\">{status_icon(c.status)}</td>"
            f"<td class=\"name\">{esc(c.name)}</td>"
            f"<td>{esc(c.requirement)}</td>"
            f"<td>{esc(c.actual)}</td>"
            f"<td class=\"notes\">{esc(c.notes)}</td>"
            "</tr>"
        )

    perf_rows = []
    # Dedicated requirements vs actuals performance table
    for c in ev.checks:
        if c.status == "skip" and not c.actual.startswith("No "):
            continue
        badge = {
            "pass": '<span class="badge pass">PASS</span>',
            "fail": '<span class="badge fail">FAIL</span>',
            "skip": '<span class="badge skip">N/A</span>',
            "info": '<span class="badge info">INFO</span>',
        }.get(c.status, "")
        perf_rows.append(
            "<tr>"
            f"<td>{esc(c.name)}</td>"
            f"<td class=\"req\">{esc(c.requirement)}</td>"
            f"<td class=\"act\">{esc(c.actual)}</td>"
            f"<td>{badge}</td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Release Performance and Compliance — dwg-dnssec-signer</title>
<style>
  @page {{ size: A4; margin: 14mm; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: "Segoe UI", "Helvetica Neue", Helvetica, Arial, sans-serif;
    background: {C_BG};
    color: {C_INK};
    font-size: 11.5px;
    line-height: 1.45;
  }}
  .page {{
    max-width: 920px;
    margin: 0 auto;
    padding: 28px 28px 48px;
  }}
  header.hero {{
    display: grid;
    grid-template-columns: 1fr auto;
    gap: 20px;
    align-items: end;
    border-bottom: 1px solid {C_LINE};
    padding-bottom: 20px;
    margin-bottom: 24px;
  }}
  .brand {{
    font-size: 13px;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    color: {C_TEAL};
    font-weight: 700;
  }}
  h1 {{
    margin: 6px 0 0;
    font-size: 28px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }}
  .subtitle {{ color: {C_MUTED}; margin-top: 6px; }}
  .verdict {{
    min-width: 148px;
    text-align: center;
    border-radius: 14px;
    padding: 18px 16px;
    border: 1px solid {C_LINE};
    background: {C_CARD};
  }}
  .verdict .label {{ font-size: 11px; color: {C_MUTED}; letter-spacing: 0.08em; }}
  .verdict .value {{
    font-size: 34px;
    font-weight: 800;
    margin-top: 4px;
  }}
  .verdict.pass .value {{ color: {C_PASS}; }}
  .verdict.fail .value {{ color: {C_FAIL}; }}
  .verdict.warn .value {{ color: {C_WARN}; }}
  .banner {{
    background: #1a2336;
    border: 1px solid {C_LINE};
    border-left: 4px solid {C_WARN};
    padding: 10px 14px;
    border-radius: 8px;
    color: {C_MUTED};
    margin-bottom: 22px;
  }}
  .meta {{
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 10px;
    margin-bottom: 26px;
  }}
  .meta .card {{
    background: {C_CARD};
    border: 1px solid {C_LINE};
    border-radius: 10px;
    padding: 12px 14px;
  }}
  .meta .k {{ color: {C_MUTED}; font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; }}
  .meta .v {{ margin-top: 4px; font-weight: 600; word-break: break-all; }}
  h2 {{
    font-size: 16px;
    margin: 28px 0 12px;
    letter-spacing: -0.01em;
  }}
  h2 .num {{
    color: {C_TEAL};
    margin-right: 8px;
  }}
  .stats {{
    display: flex;
    gap: 12px;
    margin-bottom: 12px;
  }}
  .pill {{
    background: {C_CARD};
    border: 1px solid {C_LINE};
    border-radius: 999px;
    padding: 6px 14px;
    font-weight: 600;
  }}
  .pill.pass {{ color: {C_PASS}; }}
  .pill.fail {{ color: {C_FAIL}; }}
  .pill.skip {{ color: {C_MUTED}; }}
  table.scorecard, table.perf {{
    width: 100%;
    border-collapse: collapse;
    background: {C_CARD};
    border: 1px solid {C_LINE};
    border-radius: 12px;
    overflow: hidden;
  }}
  table.scorecard th, table.perf th {{
    text-align: left;
    background: #182236;
    color: {C_MUTED};
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    padding: 10px 12px;
    border-bottom: 1px solid {C_LINE};
  }}
  table.scorecard td, table.perf td {{
    padding: 11px 12px;
    border-bottom: 1px solid {C_LINE};
    vertical-align: top;
  }}
  table.scorecard tr:last-child td, table.perf tr:last-child td {{
    border-bottom: none;
  }}
  td.status {{ width: 42px; text-align: center; }}
  td.name {{ font-weight: 650; width: 28%; }}
  td.notes {{ color: {C_MUTED}; font-size: 10.5px; }}
  td.req {{ color: {C_MUTED}; }}
  td.act {{ font-weight: 600; }}
  .mark {{
    display: inline-flex;
    width: 26px;
    height: 26px;
    border-radius: 50%;
    align-items: center;
    justify-content: center;
    font-size: 15px;
    font-weight: 800;
  }}
  .mark.pass {{ background: rgba(34,197,94,0.18); color: {C_PASS}; }}
  .mark.fail {{ background: rgba(239,68,68,0.18); color: {C_FAIL}; }}
  .mark.skip {{ background: rgba(147,164,189,0.12); color: {C_MUTED}; }}
  .mark.info {{ background: rgba(56,189,248,0.15); color: {C_ACCENT}; }}
  .badge {{
    display: inline-block;
    padding: 3px 8px;
    border-radius: 6px;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.04em;
  }}
  .badge.pass {{ background: rgba(34,197,94,0.18); color: {C_PASS}; }}
  .badge.fail {{ background: rgba(239,68,68,0.18); color: {C_FAIL}; }}
  .badge.skip {{ background: rgba(147,164,189,0.12); color: {C_MUTED}; }}
  .badge.info {{ background: rgba(56,189,248,0.15); color: {C_ACCENT}; }}
  .chart-wrap {{ margin: 14px 0; }}
  .chart {{ width: 100%; height: auto; display: block; }}
  .muted {{ color: {C_MUTED}; }}
  .scenarios {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
  }}
  .scenario {{
    background: {C_CARD};
    border: 1px solid {C_LINE};
    border-radius: 12px;
    padding: 14px 16px;
  }}
  .scenario h3 {{
    margin: 0 0 8px;
    font-size: 13px;
    color: {C_TEAL};
  }}
  .scenario ul {{ margin: 0; padding-left: 18px; color: {C_MUTED}; }}
  footer {{
    margin-top: 36px;
    padding-top: 14px;
    border-top: 1px solid {C_LINE};
    color: {C_MUTED};
    font-size: 10.5px;
  }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 10.5px;
    background: #182236;
    padding: 1px 5px;
    border-radius: 4px;
  }}
  @media print {{
    body {{ background: {C_BG}; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    .page {{ padding: 0; max-width: none; }}
  }}
</style>
</head>
<body>
<div class="page">
  <header class="hero">
    <div>
      <div class="brand">dwg-dnssec-signer</div>
      <h1>Release Performance &amp; Compliance</h1>
      <div class="subtitle">Memory-bounded DNSSEC signing — offline gates and inline proof</div>
    </div>
    <div class="verdict {verdict_cls}">
      <div class="label">Overall</div>
      <div class="value">{esc(verdict)}</div>
    </div>
  </header>

  <div class="banner">
    Generated artefact — <strong>do not commit</strong>.
    Written under <code>tmp/release-reports/</code> (gitignored) for release preparation only.
  </div>

  <div class="meta">
    <div class="card"><div class="k">Generated</div><div class="v">{esc(now)}</div></div>
    <div class="card"><div class="k">Git / binary</div><div class="v">{esc(git_describe())} · {esc(binary_version())}</div></div>
    <div class="card"><div class="k">Host</div><div class="v">{esc(platform.node())} · {esc(platform.machine())}</div></div>
    <div class="card"><div class="k">CPU</div><div class="v">{esc(cpu_model())}</div></div>
    <div class="card"><div class="k">CPUs</div><div class="v">{esc(os.cpu_count())}</div></div>
    <div class="card"><div class="k">Report dir</div><div class="v"><code>{esc(run_dir)}</code></div></div>
  </div>

  <h2><span class="num">01</span>Compliance scorecard</h2>
  <div class="stats">
    <div class="pill pass">{n_pass} PASS</div>
    <div class="pill fail">{n_fail} FAIL</div>
    <div class="pill skip">{n_skip} N/A</div>
  </div>
  <table class="scorecard">
    <thead>
      <tr>
        <th></th>
        <th>Check</th>
        <th>Requirement</th>
        <th>Actual</th>
        <th>Notes</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows)}
    </tbody>
  </table>

  <h2><span class="num">02</span>Performance: requirement vs achieved</h2>
  <table class="perf">
    <thead>
      <tr>
        <th>Scenario</th>
        <th>Gate / expectation</th>
        <th>Achieved</th>
        <th>Result</th>
      </tr>
    </thead>
    <tbody>
      {"".join(perf_rows)}
    </tbody>
  </table>

  <h2><span class="num">03</span>Graphs</h2>
  {build_charts(ev)}

  <h2><span class="num">04</span>Scenarios tested</h2>
  <div class="scenarios">
    <div class="scenario">
      <h3>Offline release scale</h3>
      <ul>
        <li>6M-owner RSS stress (NSEC3 full; NSEC/NSEC3 under one cut) at 4 GiB and 1 GiB</li>
        <li>Real <code>.com</code> snapshot — NSEC3 opt-out, alg 13, 16 threads, RSS ≤ 8 GiB</li>
        <li>Pipeline: parse → external sort → denial → parallel RRSIG → output</li>
      </ul>
    </div>
    <div class="scenario">
      <h3>Inline ~100k proof</h3>
      <ul>
        <li>Signing speed: forced AXFR denial rebuild + DDNS latency</li>
        <li>Update handling: DDNS batches and primary IXFR/AXFR ingress</li>
        <li>Rapid correctness: overlapping churn + <code>dnssec-verify</code></li>
      </ul>
    </div>
    <div class="scenario">
      <h3>IXFR E2E pipeline stress</h3>
      <ul>
        <li>Large synthetic zone (default 25M owners; push 50M–100M)</li>
        <li>Clock: primary NOTIFY → signer IXFR/sign → distribution IXFR done</li>
        <li>Rapid overlap + growing batches + mixed; record break point</li>
      </ul>
    </div>
  </div>

  <h2><span class="num">05</span>Reproduce</h2>
  <p class="muted">
    Offline: <code>./scripts/release_performance_report.sh --run-gates</code><br/>
    Inline: <code>demo/scripts/bench-00-genzone.sh</code> then <code>bench-01</code>…<code>03</code>,
    then <code>./scripts/release_performance_report.sh --include-inline</code>
  </p>

  <footer>
    dwg-dnssec-signer · release performance &amp; compliance · {esc(now)} ·
    artefact dir <code>{esc(run_dir)}</code> · never commit this PDF
  </footer>
</div>
</body>
</html>
"""


def chrome_pdf(html_path: Path, pdf_path: Path) -> None:
    chrome = which("google-chrome-stable") or which("google-chrome") or which("chromium")
    if not chrome:
        raise FileNotFoundError("chrome/chromium not found")
    # file:// URL
    url = html_path.resolve().as_uri()
    cmd = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_path}",
        url,
    ]
    subprocess.run(cmd, check=True, capture_output=True)


def evidence_git_sha(data: dict | None) -> str | None:
    if not isinstance(data, dict):
        return None
    for key in ("git_sha", "git", "sha", "commit"):
        v = data.get(key)
        if isinstance(v, str) and len(v) >= 7:
            return v
        if isinstance(v, dict) and v.get("sha"):
            return str(v["sha"])
    return None


def sha_matches(expected: str | None, actual: str | None) -> bool:
    if not expected or not actual:
        return False
    n = min(len(expected), len(actual), 12)
    return expected[:n] == actual[:n]


def collect_evidence(
    run_dir: Path,
    *,
    include_inline: bool,
    com_run: Path | None,
    include_ixfr: bool = True,
    allow_stale: bool = False,
) -> Evidence:
    """Collect evidence bound to this run_dir.

    Without ``allow_stale``, never pull the newest ``tmp/bench`` / IXFR /
    demo bench from elsewhere on disk — only paths recorded in gates.json
    or present under run_dir.
    """
    ev = Evidence()
    ev.gates = load_gates_summary(run_dir)
    integration_path = run_dir / "integration.json"
    if integration_path.is_file():
        ev.integration = json.loads(integration_path.read_text(encoding="utf-8"))

    manifest_path = run_dir / "manifest.json"
    expected_sha = None
    if manifest_path.is_file():
        try:
            man = json.loads(manifest_path.read_text(encoding="utf-8"))
            expected_sha = evidence_git_sha(man)
        except (OSError, json.JSONDecodeError):
            man = None
    else:
        man = None

    if com_run is None and ev.gates and ev.gates.get("com_run"):
        com_run = Path(ev.gates["com_run"])
    if com_run is None and allow_stale:
        com_run = latest_com_run()
    ev.com_run = com_run
    if com_run and (com_run / "measurement.log").is_file():
        ev.com_meas = parse_measurement(com_run / "measurement.log")

    stress_log = None
    if ev.gates and ev.gates.get("stress_log"):
        stress_log = Path(ev.gates["stress_log"])
    if stress_log is None:
        candidate = run_dir / "stress_rss.log"
        if candidate.is_file():
            stress_log = candidate
    if stress_log and stress_log.is_file():
        ev.stress_cases, ev.stress_passed = parse_stress_log(stress_log)

    if include_inline:
        if allow_stale:
            ev.inline = collect_inline_reports()
        else:
            # Only accept demo reports that declare a matching git SHA.
            matched = []
            for rep in collect_inline_reports(limit_per_bench=3):
                rep_sha = evidence_git_sha(rep)
                if expected_sha and sha_matches(expected_sha, rep_sha):
                    matched.append(rep)
            ev.inline = matched

    if include_ixfr:
        ixfr_path = None
        if ev.gates and ev.gates.get("ixfr_report"):
            ixfr_path = Path(ev.gates["ixfr_report"])
        if ixfr_path is None:
            candidate = run_dir / "ixfr-e2e" / "report.json"
            if candidate.is_file():
                ixfr_path = candidate
        if ixfr_path and ixfr_path.is_file():
            try:
                data = json.loads(ixfr_path.read_text(encoding="utf-8"))
                data["_path"] = str(ixfr_path)
                ev.ixfr_e2e = data
            except (OSError, json.JSONDecodeError):
                ev.ixfr_e2e = None
        elif allow_stale:
            ev.ixfr_e2e = latest_ixfr_e2e_report()
        else:
            ev.ixfr_e2e = None

    for name, attr in (
        ("offline_matrix.json", "offline_matrix"),
        ("daemon_matrix.json", "daemon_matrix"),
    ):
        mp = run_dir / name
        if mp.is_file():
            try:
                setattr(ev, attr, json.loads(mp.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                setattr(ev, attr, None)

    # Honour integration_status=skipped from gates (do not treat as pass)
    if ev.gates and ev.gates.get("integration_status") == "skipped":
        if isinstance(ev.integration, dict):
            ev.integration = dict(ev.integration)
            ev.integration["passed"] = False
            ev.integration["skipped"] = True
        ev.gates = dict(ev.gates)
        ev.gates["integration_passed"] = False

    ev.checks = build_checks(ev)
    return ev


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run-dir", type=Path)
    p.add_argument("--include-inline", action="store_true")
    p.add_argument(
        "--no-ixfr-e2e",
        action="store_true",
        help="Skip latest tmp/ixfr-e2e-stress/*/report.json",
    )
    p.add_argument("--com-run", type=Path)
    p.add_argument(
        "--allow-stale",
        action="store_true",
        help="Allow falling back to newest tmp/bench / IXFR / demo reports outside run-dir",
    )
    p.add_argument(
        "--baseline",
        default=None,
        help="Prior release baseline: path, vX.Y.Z, or 'previous'",
    )
    p.add_argument(
        "--write-baseline",
        action="store_true",
        help="Write perf-baseline.json snapshot into the run dir",
    )
    p.add_argument(
        "--md-only",
        action="store_true",
        help="Write HTML + summary.md without PDF",
    )
    args = p.parse_args()

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = (args.run_dir or (ROOT / "tmp" / "release-reports" / stamp)).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    ev = collect_evidence(
        run_dir,
        include_inline=args.include_inline,
        com_run=args.com_run,
        include_ixfr=not args.no_ixfr_e2e,
        allow_stale=args.allow_stale,
    )

    baseline_path = None
    try:
        baseline_path = resolve_baseline(args.baseline)
    except FileNotFoundError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 2
    if baseline_path is not None:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        ev.checks.extend(compare_baseline(ev, baseline))
        print(f"baseline: {baseline_path}", flush=True)

    html_doc = build_html(ev, run_dir)
    html_path = run_dir / "release-performance-compliance.html"
    html_path.write_text(html_doc, encoding="utf-8")
    print(f"wrote {html_path}", flush=True)

    verdict, _ = overall_banner(ev.checks)
    summary_path = run_dir / "summary.md"
    write_summary_md(summary_path, ev, verdict=verdict, baseline_path=baseline_path)
    print(f"wrote {summary_path}", flush=True)

    # Pointer markdown kept for compatibility
    md_path = run_dir / "release-performance-compliance.md"
    md_path.write_text(
        "# Release Performance and Compliance\n\n"
        f"See [`summary.md`](summary.md) for the checklist (verdict: **{verdict}**).\n\n"
        f"- HTML: `{html_path.name}`\n"
        f"- PDF: `release-performance-compliance.pdf`\n"
        f"- Summary: `summary.md`\n\n"
        "**Do not commit** files under `tmp/release-reports/`.\n",
        encoding="utf-8",
    )

    snap = extract_perf_snapshot(ev)
    man_path = run_dir / "manifest.json"
    if man_path.is_file():
        try:
            host = json.loads(man_path.read_text(encoding="utf-8")).get("host") or {}
            if host:
                snap["host"] = {
                    "cpu": host.get("cpu"),
                    "mem_bytes": host.get("mem_bytes"),
                    "machine": host.get("machine"),
                    "hostname": host.get("hostname"),
                }
        except (OSError, json.JSONDecodeError):
            pass
    if args.write_baseline or verdict == "PASS":
        base_out = run_dir / "perf-baseline.json"
        base_out.write_text(json.dumps(snap, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {base_out}", flush=True)

    meta = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "git": git_full_sha() or git_describe(),
        "binary": binary_version(),
        "verdict": verdict,
        "baseline": str(baseline_path) if baseline_path else None,
        "gates": ev.gates,
        "com_run": str(ev.com_run) if ev.com_run else None,
        "com_measurement": ev.com_meas,
        "stress_cases": ev.stress_cases,
        "inline_reports": ev.inline,
        "ixfr_e2e": ev.ixfr_e2e,
        "offline_matrix": ev.offline_matrix,
        "daemon_matrix": ev.daemon_matrix,
        "checks": [c.__dict__ for c in ev.checks],
        "html": str(html_path),
        "summary": str(summary_path),
    }
    (run_dir / "report-meta.json").write_text(
        json.dumps(meta, indent=2) + "\n", encoding="utf-8"
    )

    # Exit codes: FAIL→1, INCOMPLETE→3, PASS→0 (PDF missing→2)
    exit_rc = 0
    if verdict == "FAIL":
        exit_rc = 1
    elif verdict == "INCOMPLETE":
        exit_rc = 3

    if args.md_only:
        print(html_path)
        return exit_rc

    pdf_path = run_dir / "release-performance-compliance.pdf"
    try:
        chrome_pdf(html_path, pdf_path)
    except FileNotFoundError:
        print(
            "UNVERIFIED: Chrome/Chromium missing for HTML→PDF; HTML kept at "
            f"{html_path}",
            file=sys.stderr,
        )
        return 2 if exit_rc == 0 else exit_rc
    except subprocess.CalledProcessError as e:
        err = (e.stderr or b"").decode("utf-8", errors="replace")[:500]
        print(f"UNVERIFIED: chrome PDF failed: {err}", file=sys.stderr)
        return 2 if exit_rc == 0 else exit_rc

    print(f"wrote {pdf_path}", flush=True)
    print(pdf_path)
    return exit_rc


if __name__ == "__main__":
    raise SystemExit(main())
