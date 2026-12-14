#!/usr/bin/env python3
"""Thin wrapper around `dwg-dnssec-signer genzone` (com-like synthetic zones).

Prefer the Rust CLI directly:

  dwg-dnssec-signer genzone --owners 100000 --apex example. -o out.zone --progress

This script preserves the previous flag surface for older recipes.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path


def find_binary() -> str:
    env = os.environ.get("DWG_DNSSEC_SIGNER")
    if env:
        return env
    root = Path(__file__).resolve().parents[1]
    # Prefer in-tree builds so a stale PATH install cannot hide new subcommands.
    for candidate in (
        root / "target" / "release" / "dwg-dnssec-signer",
        root / "target" / "debug" / "dwg-dnssec-signer",
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    which = shutil.which("dwg-dnssec-signer")
    if which:
        return which
    sys.stderr.write(
        "gen_synthetic_zone.py: dwg-dnssec-signer not found; build it or set DWG_DNSSEC_SIGNER\n"
    )
    raise SystemExit(2)


def main() -> int:
    p = argparse.ArgumentParser(
        description="Generate a synthetic com-like zone (wrapper for dwg-dnssec-signer genzone)"
    )
    p.add_argument("--owners", type=int, default=10_000)
    p.add_argument("--secure-frac", type=float, default=0.025)
    p.add_argument("--apex", default="example.")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--progress", action="store_true")
    args = p.parse_args()

    cmd = [
        find_binary(),
        "genzone",
        "--owners",
        str(args.owners),
        "--secure-frac",
        str(args.secure_frac),
        "--apex",
        args.apex,
        "-o",
        args.output,
    ]
    if args.progress:
        cmd.append("--progress")
    return subprocess.call(cmd)


if __name__ == "__main__":
    raise SystemExit(main())
