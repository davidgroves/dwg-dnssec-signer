#!/usr/bin/env python3
"""Draw the do-release step board (ANSI checklist; curses when --curses and TTY)."""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from do_release_state import (  # noqa: E402
    CUT_STEPS,
    cut_allowed,
    fmt_duration,
    load_state,
    remaining_eta_s,
)

STATUS_GLYPH = {
    "pending": "[ ]",
    "running": "[>]",
    "passed": "[x]",
    "failed": "[!]",
    "skipped": "[-]",
    "blocked": "[#]",
}

STATUS_COLOR = {
    "pending": "\033[90m",
    "running": "\033[36m",
    "passed": "\033[32m",
    "failed": "\033[31m",
    "skipped": "\033[90m",
    "blocked": "\033[33m",
}
RESET = "\033[0m"
BOLD = "\033[1m"


def render_board(report_dir: Path, *, color: bool = True) -> str:
    state = load_state(report_dir)
    rem, src = remaining_eta_s(state)
    ok, cut_msg = cut_allowed(state, report_dir)
    lines: list[str] = []

    def style(text: str, code: str) -> str:
        if not color or not code:
            return text
        return f"{code}{text}{RESET}"

    lines.append(style("dwg-dnssec-signer do-release", BOLD))
    lines.append(f"  version:  {state.get('tag')}")
    lines.append(f"  stamp:    {report_dir}")
    clean = "yes" if state.get("clean_full_run") else "no"
    partial = "yes" if state.get("partial_or_resume") else "no"
    lines.append(f"  clean_full_run: {clean}   partial/resume: {partial}")
    lines.append(f"  ETA remaining: ~{fmt_duration(rem)} ({src})")
    lines.append("")
    lines.append(
        "  Resume can fix failed stages; tagging requires a clean full PASS"
    )
    lines.append("  (./scripts/do-release.sh --clean --version vX.Y.Z).")
    lines.append("")

    width = shutil.get_terminal_size((100, 24)).columns
    for step in state.get("steps") or []:
        st = step.get("status") or "pending"
        glyph = STATUS_GLYPH.get(st, "[?]")
        label = step.get("label") or step.get("id")
        eta = fmt_duration(step.get("eta_s"))
        dur = step.get("duration_s")
        right = f"~{eta}"
        if dur is not None and st in ("passed", "failed"):
            right = fmt_duration(dur)
        note = step.get("note") or ""
        left = f"  {glyph} {label}"
        pad = max(1, min(width, 100) - len(left) - len(right) - 2)
        row = f"{left}{' ' * pad}{right}"
        if note and st in ("failed", "blocked", "running"):
            row = f"{row}\n      {note}"
        lines.append(style(row, STATUS_COLOR.get(st, "")))

    lines.append("")
    if ok:
        lines.append(style("  cut: ALLOWED (clean full PASS)", "\033[32m"))
    else:
        lines.append(style(f"  cut: BLOCKED — {cut_msg}", "\033[33m"))
        blocked = [
            s["id"]
            for s in state["steps"]
            if s["id"] in CUT_STEPS and s["status"] == "blocked"
        ]
        if blocked:
            lines.append(f"  blocked cut steps: {', '.join(blocked)}")
    lines.append("")
    return "\n".join(lines)


def draw_curses(report_dir: Path) -> int:
    try:
        import curses
    except ImportError:
        sys.stdout.write(render_board(report_dir, color=False) + "\n")
        return 0

    def _main(stdscr) -> None:
        curses.curs_set(0)
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_GREEN, -1)
            curses.init_pair(2, curses.COLOR_RED, -1)
            curses.init_pair(3, curses.COLOR_CYAN, -1)
            curses.init_pair(4, curses.COLOR_YELLOW, -1)
        stdscr.clear()
        text = render_board(report_dir, color=False)
        last_i = 0
        for i, line in enumerate(text.splitlines()):
            if i >= curses.LINES - 2:
                break
            attr = curses.A_NORMAL
            if "[x]" in line:
                attr = curses.color_pair(1) if curses.has_colors() else curses.A_BOLD
            elif "[!]" in line:
                attr = curses.color_pair(2) if curses.has_colors() else curses.A_BOLD
            elif "[>]" in line:
                attr = curses.color_pair(3) if curses.has_colors() else curses.A_BOLD
            elif "[#]" in line or "BLOCKED" in line:
                attr = curses.color_pair(4) if curses.has_colors() else curses.A_BOLD
            try:
                stdscr.addnstr(i, 0, line, max(1, curses.COLS - 1), attr)
            except curses.error:
                pass
            last_i = i
        try:
            stdscr.addnstr(
                min(curses.LINES - 1, last_i + 2),
                0,
                "Press any key to continue…",
                max(1, curses.COLS - 1),
            )
        except curses.error:
            pass
        stdscr.refresh()
        stdscr.getch()

    curses.wrapper(_main)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--report-dir", required=True)
    ap.add_argument("--curses", action="store_true", help="fullscreen board until keypress")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()
    report_dir = Path(args.report_dir)
    if args.curses and sys.stdout.isatty():
        return draw_curses(report_dir)
    color = not args.no_color and sys.stdout.isatty()
    sys.stdout.write(render_board(report_dir, color=color))
    if not sys.stdout.isatty():
        sys.stdout.write("\n" if False else "")  # board already ends with \n
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
