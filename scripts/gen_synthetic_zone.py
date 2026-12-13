#!/usr/bin/env python3
"""Generate a synthetic com-like zone for CI-scale benchmarks."""

from __future__ import annotations

import argparse
import sys


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--owners", type=int, default=10_000)
    p.add_argument("--secure-frac", type=float, default=0.04)
    p.add_argument("--apex", default="example.")
    p.add_argument("-o", "--output", required=True)
    args = p.parse_args()

    apex = args.apex if args.apex.endswith(".") else args.apex + "."
    label = apex.rstrip(".")

    with open(args.output, "w", encoding="ascii") as f:
        f.write(
            f"{apex}\t900\tin\tsoa\tns1.{apex}\thostmaster.{apex}\t1\t1800\t900\t604800\t900\n"
        )
        f.write(f"{apex}\t172800\tin\tns\tns1.{apex}\n")
        f.write(f"{apex}\t172800\tin\tns\tns2.{apex}\n")
        f.write(f"ns1.{apex}\t172800\tin\ta\t192.0.2.1\n")
        f.write(f"ns2.{apex}\t172800\tin\ta\t192.0.2.2\n")

        for i in range(args.owners):
            name = f"n{i:08d}.{apex}"
            f.write(f"{name}\t172800\tin\tns\tns1.{name}\n")
            f.write(f"{name}\t172800\tin\tns\tns2.{name}\n")
            if (i / max(args.owners, 1)) < args.secure_frac:
                digest = f"{i:064x}"[:64]
                f.write(f"{name}\t86400\tin\tds\t{1000 + (i % 50000)} 13 2 {digest}\n")

    print(f"wrote {args.owners} owners under {apex} -> {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
