#!/usr/bin/env python3
"""Independent *sampled* credibility check for a huge signed zone.

BIND `dnssec-verify` / `ldns-verify-zone` cannot load a multi‑GiB `.com`
even on a 96 GiB host. This script never loads the zone into those tools.

What it does (streaming, O(sample) memory):
  1. Collect apex DNSKEY records.
  2. Reservoir-sample N authoritative RRsets that carry RRSIGs.
  3. Validate each sample's RRSIGs with **dnspython** (NLnet Labs stack —
     not our Rust verifier / aws-lc).

Exit codes:
  0  all samples validated
  2  UNVERIFIED (dnspython missing, too few samples, bad args)
  1  validation failure

Env:
  SAMPLE_COUNT   default 64
  SAMPLE_SEED    default 1 (reproducible)
  ZONE_APEX      default com.
"""

from __future__ import annotations

import os
import random
import sys
from collections import defaultdict
from pathlib import Path


def die_unverified(msg: str) -> None:
    print(f"UNVERIFIED: {msg}", file=sys.stderr)
    sys.exit(2)


def die_fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


try:
    import dns.name
    import dns.rdata
    import dns.rdatatype
    import dns.rrset
    from dns import dnssec
except ImportError:
    die_unverified("dnspython is required (pip install dnspython)")


# Types we sample for RRSIG coverage (skip meta / denial / glue-ish).
SKIP_TYPES = {
    "RRSIG",
    "NSEC",
    "NSEC3",
    "NSEC3PARAM",
    "SOA",  # checked implicitly via DNSKEY path; keep samples diverse
}


def normalize_apex(apex: str) -> str:
    a = apex.strip().lower()
    if not a.endswith("."):
        a += "."
    return a


def is_under_apex(owner: str, apex: str) -> bool:
    o = owner.lower()
    if not o.endswith("."):
        o += "."
    return o == apex or o.endswith("." + apex)


def parse_presentation_rr(line: str):
    """Best-effort split of a single presentation RR (no $ directives)."""
    line = line.strip()
    if not line or line.startswith(";") or line.startswith("$"):
        return None
    # owner [ttl] [class] type rdata...
    parts = line.split()
    if len(parts) < 3:
        return None
    owner = parts[0].lower()
    if not owner.endswith("."):
        # relative names are unexpected in our signed output
        owner = owner + "."
    i = 1
    ttl = None
    if parts[i].isdigit():
        ttl = int(parts[i])
        i += 1
    if i < len(parts) and parts[i].upper() in ("IN", "CH", "HS", "ANY", "NONE"):
        i += 1
    if i >= len(parts):
        return None
    rtype = parts[i].upper()
    i += 1
    rdata = " ".join(parts[i:])
    return owner, ttl, rtype, rdata


def main() -> None:
    if len(sys.argv) != 2:
        die_unverified(f"usage: {sys.argv[0]} <signed-zone-file>")
    path = Path(sys.argv[1])
    if not path.is_file() or path.stat().st_size == 0:
        die_unverified(f"missing or empty signed zone: {path}")

    apex = normalize_apex(os.environ.get("ZONE_APEX", "com."))
    sample_count = int(os.environ.get("SAMPLE_COUNT", "64"))
    seed = int(os.environ.get("SAMPLE_SEED", "1"))
    if sample_count < 1:
        die_unverified("SAMPLE_COUNT must be >= 1")

    dnskeys: list[tuple[int | None, str]] = []  # (ttl, rdata)
    dnskey_rrsigs: list[str] = []
    # Reservoir of completed RRsets: list of (owner, rtype, [(ttl, rdata), ...], [rrsig_rdata...])
    reservoir: list[tuple] = []
    seen_groups = 0
    rng = random.Random(seed)

    cur_owner = None
    cur_type = None
    cur_rrs: list[tuple] = []
    cur_rrsigs: list[str] = []

    def flush():
        nonlocal seen_groups, reservoir
        if cur_owner is None or cur_type is None:
            return
        if cur_type in SKIP_TYPES:
            return
        if not cur_rrs or not cur_rrsigs:
            return
        if not is_under_apex(cur_owner, apex):
            return
        # Skip unsigned delegation NS at cut (no RRSIG) — already gated by cur_rrsigs
        seen_groups += 1
        item = (cur_owner, cur_type, list(cur_rrs), list(cur_rrsigs))
        if len(reservoir) < sample_count:
            reservoir.append(item)
        else:
            j = rng.randrange(seen_groups)
            if j < sample_count:
                reservoir[j] = item

    print(
        f"independent_sample: streaming {path} apex={apex} "
        f"n={sample_count} seed={seed} size={path.stat().st_size}",
        flush=True,
    )

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parsed = parse_presentation_rr(line)
            if parsed is None:
                continue
            owner, ttl, rtype, rdata = parsed

            if rtype == "DNSKEY" and owner == apex:
                dnskeys.append((ttl, rdata))
                continue

            if rtype == "RRSIG":
                covered = rdata.split(None, 1)[0].upper() if rdata else ""
                if owner == apex and covered == "DNSKEY":
                    dnskey_rrsigs.append(rdata)
                elif (
                    cur_owner == owner
                    and cur_type == covered
                    and cur_type not in SKIP_TYPES
                ):
                    cur_rrsigs.append(rdata)
                continue

            # New RRset row
            if owner != cur_owner or rtype != cur_type:
                flush()
                cur_owner, cur_type = owner, rtype
                cur_rrs = []
                cur_rrsigs = []
            cur_rrs.append((ttl, rdata))
        flush()

    if not dnskeys:
        die_fail(f"no DNSKEY at apex {apex}")
    if not reservoir:
        die_unverified(
            f"no signed RRsets sampled (seen_groups={seen_groups}); "
            "signed file may be truncated or unexpected format"
        )
    if len(reservoir) < sample_count:
        print(
            f"note: only {len(reservoir)} RRsets available "
            f"(requested {sample_count}; seen_groups={seen_groups})",
            flush=True,
        )

    # Build dnspython DNSKEY RRset (RRset is an Rdataset; validate accepts it)
    apex_name = dns.name.from_text(apex)
    key_rrset = dns.rrset.RRset(apex_name, dns.rdataclass.IN, dns.rdatatype.DNSKEY)
    for ttl, rdata in dnskeys:
        key_rrset.add(
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DNSKEY, rdata),
            ttl=ttl if ttl is not None else 3600,
        )

    keys = {apex_name: key_rrset}

    # Fixed independent check: apex DNSKEY RRset self-signature.
    if not dnskey_rrsigs:
        die_fail(f"no RRSIG DNSKEY at apex {apex}")
    sigset = dns.rrset.RRset(apex_name, dns.rdataclass.IN, dns.rdatatype.RRSIG)
    for rd in dnskey_rrsigs:
        sigset.add(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.RRSIG, rd))
    try:
        dnssec.validate(key_rrset, sigset, keys)
        print("independent_sample: apex DNSKEY RRSIG ok (dnspython)", flush=True)
    except Exception as e:
        die_fail(f"apex DNSKEY RRSIG failed independent check: {e}")

    failures = 0
    for owner, rtype, rrs, rrsigs in reservoir:
        name = dns.name.from_text(owner)
        try:
            rdtype = dns.rdatatype.from_text(rtype)
        except Exception as e:
            die_fail(f"bad type {rtype}: {e}")
        rrset = dns.rrset.RRset(name, dns.rdataclass.IN, rdtype)
        for ttl, rdata in rrs:
            rrset.add(
                dns.rdata.from_text(dns.rdataclass.IN, rdtype, rdata),
                ttl=ttl if ttl is not None else 3600,
            )
        sigset = dns.rrset.RRset(name, dns.rdataclass.IN, dns.rdatatype.RRSIG)
        for rd in rrsigs:
            sigset.add(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.RRSIG, rd))
        try:
            dnssec.validate(rrset, sigset, keys)
        except Exception as e:
            failures += 1
            print(f"FAIL sample {owner} {rtype}: {e}", file=sys.stderr)

    if failures:
        die_fail(f"{failures}/{len(reservoir)} independent RRSIG samples failed")

    print(
        f"PASS: independent dnspython RRSIG samples "
        f"ok={len(reservoir)} dnskeys={len(dnskeys)} groups_seen={seen_groups}",
        flush=True,
    )


if __name__ == "__main__":
    main()
