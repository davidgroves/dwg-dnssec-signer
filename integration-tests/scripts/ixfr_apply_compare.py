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


def _unfold_presentation(path: str) -> list[str]:
    """Join dig ``(`` / ``)`` folded RDATA into single logical lines."""
    lines: list[str] = []
    buf: list[str] = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith(";") or line.startswith("$"):
                continue
            if buf:
                buf.append(line)
                if ")" in line:
                    joined = " ".join(buf)
                    joined = joined.replace("(", " ").replace(")", " ")
                    lines.append(" ".join(joined.split()))
                    buf = []
                continue
            if "(" in line and ")" not in line:
                buf = [line]
                continue
            lines.append(line)
    return lines


def parse_rrs(path: str) -> list[tuple[str, str, str, str]]:
    """Return list of (owner, ttl, rdtype, rdata) lowercased owner/type.

    dig presentation is usually ``name ttl IN type rdata…``. Use maxsplit=4 so
    class and type stay separate; maxsplit=3 glues ``type`` into rdata and every
    classful line is dropped.
    """
    out: list[tuple[str, str, str, str]] = []
    for line in _unfold_presentation(path):
        # name ttl [class] type rdata
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        owner = parts[0].lower()
        ttl = parts[1]
        idx = 2
        if parts[idx].upper() in ("IN", "CH", "HS", "ANY"):
            idx += 1
        if len(parts) <= idx:
            continue
        rdtype = parts[idx].upper()
        rdata = " ".join(parts[idx + 1 :]).strip() if len(parts) > idx + 1 else ""
        if not rdata:
            continue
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

    soas = [(i, r) for i, r in enumerate(ixfr_rrs) if r[2] == "SOA"]
    if len(soas) < 2:
        die(f"IXFR needs >=2 SOA bookends, got {len(soas)}")

    # RFC 1995: SOA(new), (SOA(old), deletes…, SOA(new), adds…)*, SOA(new).
    # Framing SOAs only — zone SOA RRs must not appear inside delete/add sections.
    i = 1  # skip leading current SOA
    last_soa = ixfr_rrs[0]
    while i < len(ixfr_rrs):
        if ixfr_rrs[i][2] != "SOA":
            die(f"IXFR expected SOA delimiter at index {i}, got {ixfr_rrs[i][2]}")
        if i == len(ixfr_rrs) - 1:
            last_soa = ixfr_rrs[i]
            break
        # old SOA — start deletes
        i += 1
        while i < len(ixfr_rrs) and ixfr_rrs[i][2] != "SOA":
            owner, _ttl, rdtype, rdata = ixfr_rrs[i]
            key = (owner, rdtype)
            if key in state:
                state[key].discard(rdata)
                if not state[key]:
                    del state[key]
            i += 1
        if i >= len(ixfr_rrs) or ixfr_rrs[i][2] != "SOA":
            die("IXFR missing new SOA after deletes")
        last_soa = ixfr_rrs[i]
        i += 1
        while i < len(ixfr_rrs) and ixfr_rrs[i][2] != "SOA":
            owner, _ttl, rdtype, rdata = ixfr_rrs[i]
            state.setdefault((owner, rdtype), set()).add(rdata)
            i += 1
    owner, _ttl, rdtype, rdata = last_soa
    state[(owner, rdtype)] = {rdata}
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
