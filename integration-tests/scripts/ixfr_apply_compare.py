#!/usr/bin/env python3
"""Apply an IXFR delta to AXFR@S1 and compare to AXFR@S2 (sorted RRset equality).

Usage:
  ixfr_apply_compare.py --axfr-old old.txt --axfr-new new.txt --ixfr ixfr.txt

Zonefiles are dig-style presentation (one RR per line). Soft fails are hard errors.
Small-zone only: refuses if unique owners exceed DWG_SYSTEST_MAX_OWNERS (default 5000).
"""
from __future__ import annotations

import argparse
import os
import sys
from collections import defaultdict


def die(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def parse_rrs(path: str) -> list[tuple[str, str, str, str]]:
    """Return list of (owner, ttl, rdtype, rdata) lowercased owner/type."""
    out: list[tuple[str, str, str, str]] = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith(";"):
                continue
            if line.startswith("$"):
                continue
            parts = line.split(None, 3)
            if len(parts) < 4:
                # owner ttl class type  OR owner ttl type rdata
                parts = line.split(None, 4)
            if len(parts) < 4:
                continue
            owner = parts[0].lower()
            # dig usually: name ttl class type rdata
            ttl = parts[1]
            rest = parts[2:]
            if rest and rest[0].upper() in ("IN", "CH", "HS", "ANY"):
                rest = rest[1:]
            if len(rest) < 2:
                continue
            rdtype = rest[0].upper()
            rdata = " ".join(rest[1:]).strip()
            out.append((owner, ttl, rdtype, rdata))
    return out


def rrset_map(rrs: list[tuple[str, str, str, str]]) -> dict[tuple[str, str], set[str]]:
    m: dict[tuple[str, str], set[str]] = defaultdict(set)
    for owner, _ttl, rdtype, rdata in rrs:
        m[(owner, rdtype)].add(rdata)
    return m


def owner_count(rrs: list[tuple[str, str, str, str]]) -> int:
    return len({o for o, _, _, _ in rrs})


def apply_ixfr(
    base: dict[tuple[str, str], set[str]],
    ixfr_rrs: list[tuple[str, str, str, str]],
) -> dict[tuple[str, str], set[str]]:
    """RFC 1995 style: SOA...; remove...; SOA; add...; SOA.

    We treat alternating remove/add sections delimited by SOA.
    """
    state = {k: set(v) for k, v in base.items()}
    if not ixfr_rrs:
        die("empty IXFR")

    # Find SOA rdata sequence
    soas = [(i, r) for i, r in enumerate(ixfr_rrs) if r[2] == "SOA"]
    if len(soas) < 2:
        die(f"IXFR needs >=2 SOA bookends, got {len(soas)}")

    # Skip leading SOA (current), then remove until next SOA, add until next, ...
    i = soas[0][0] + 1
    mode = "remove"
    while i < len(ixfr_rrs):
        owner, _ttl, rdtype, rdata = ixfr_rrs[i]
        if rdtype == "SOA":
            mode = "add" if mode == "remove" else "remove"
            i += 1
            continue
        key = (owner, rdtype)
        if mode == "remove":
            if key in state:
                state[key].discard(rdata)
                if not state[key]:
                    del state[key]
        else:
            state.setdefault(key, set()).add(rdata)
        i += 1
    return state


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--axfr-old", required=True)
    p.add_argument("--axfr-new", required=True)
    p.add_argument("--ixfr", required=True)
    args = p.parse_args()

    max_owners = int(os.environ.get("DWG_SYSTEST_MAX_OWNERS", "5000"))

    old_rrs = parse_rrs(args.axfr_old)
    new_rrs = parse_rrs(args.axfr_new)
    ixfr_rrs = parse_rrs(args.ixfr)

    for label, rrs in (("old", old_rrs), ("new", new_rrs)):
        n = owner_count(rrs)
        if n > max_owners:
            die(f"{label} AXFR has {n} owners > max {max_owners}")

    old_map = rrset_map(old_rrs)
    new_map = rrset_map(new_rrs)
    applied = apply_ixfr(old_map, ixfr_rrs)

    # Compare ignoring TTL differences: RDATA sets per (owner, type)
    if applied != new_map:
        only_applied = sorted(set(applied) - set(new_map))
        only_new = sorted(set(new_map) - set(applied))
        both = sorted(set(applied) & set(new_map))
        diffs = []
        for k in both:
            if applied[k] != new_map[k]:
                diffs.append(
                    f"{k}: applied={sorted(applied[k])!r} new={sorted(new_map[k])!r}"
                )
        msg = ["IXFR apply != AXFR@new"]
        if only_applied:
            msg.append(f"  only in applied: {only_applied[:20]}")
        if only_new:
            msg.append(f"  only in new: {only_new[:20]}")
        if diffs:
            msg.append("  rdata diffs:")
            msg.extend(f"    {d}" for d in diffs[:20])
        die("\n".join(msg))

    print(
        f"PASS: IXFR apply matches AXFR@new "
        f"(owners={owner_count(new_rrs)} rrsets={len(new_map)})",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
