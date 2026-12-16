# Offline CLI reference

Binary: `dwg-dnssec-signer`. Subcommands: `sign`, `verify`, `keygen`, `ds`,
`settime`, `rollover`, `genzone`. Regenerated `--help` text:
[Generated help](generated/README.md).

## `sign` essentials

Needs one apex SOA, apex NS, and usable keys for the chosen algorithms.
Output is written beside the destination and renamed into place on success.
Destination must be a writable regular file or absent (not a symlink).

| Flag | Notes |
|------|--------|
| `--memory-limit` | Peak process RSS. Default `auto` ≈ half of RAM (cgroup-aware on Linux). Below 1 GiB warns once; untested |
| `--tmpdir` | Scratch for spill. Must be empty, or pass `--start-clean`. Removed at end unless `--skip-clean` |
| `--direct-io` | Linux only; aligned `O_DIRECT` for scratch. Fails on unsupported FS (e.g. tmpfs) |
| `--denial nsec\|nsec3` | Default `nsec3` |
| `--nsec3-opt-out` | Skip insecure delegations in the NSEC3 chain |
| `--nsec3-salt` / `--nsec3-iterations` | Hex salt; iterations default `0` |
| `--key-dir` / `--key` | Key directory and/or explicit key bases (BIND pairs; PKCS#8 via `Engine: pkcs8`) |
| `--serial keep\|increment\|unixtime\|yyyymmdd` | SOA serial policy (`yyyymmdd` = classic `YYYYMMDDxx`, spills past 99) |
| `--dnskey keep\|drop-foreign` | Zone DNSKEYs already present (`keep` = Model 2 import if peers are in the zonefile) |
| `--extra-dnskey PATH` | Repeatable peer public ZSK (BIND `.key`) merged into apex DNSKEY |
| `--cds` / `--cdnskey` | Emit CDS / CDNSKEY for KSK/CSK |
| `--zonemd sha384\|sha512` | Implies `--order canonical` |
| `--zonemd-scheme simple\|merkle3` | Collation (`simple` = RFC 8976; `merkle3` = experimental) |
| `--apex-txt SPEC` | Signer-owned apex TXT (`match=REGEX;template=TEXT`; optional `;ttl=N`; `{serial}` = input SOA) |
| `--backend-version` | Publish `_backend-version` TXT with the input SOA serial |
| `--order sectioned\|canonical` | Default `sectioned` |
| `--presorted` | Input already in canonical owner order; skip external sort |
| `--inception` / `--expiration` / `--now` | Absolute or relative times; default inception=now, expiration=now+30d |
| `--multi-alg-policy all\|multi-alg-rules` | RRSIG coverage (default `all` = RFC 4035). `multi-alg-rules` = draft selective coverage for multi-signer / pre-publish — not orphan PQC DNSKEYs ([STANDARDS.md](../../STANDARDS.md)) |
| `--rrsig-algorithms LIST` | Algorithms that produce RRSIGs (`13` or `13,18`); implies selective policy when not listing every published alg |
| `--ds-algorithms LIST` | DS/TA algorithm set for multi-alg-rules (default: published DNSKEYs) |
| `--verify-after` | Algorithm-coverage checks on staged output before replace (matches sign policy) |
| `--trust-anchor FILE` | Apex DNSKEY or parent DS; implies `--verify-after` |
| `--review-unsigned` / `--review-signed` | External gates; env `DWG_ZONE`, `DWG_STAGE`, `DWG_ZONEFILE` (+ `DWG_SERIAL` when known) |
| `--review-timeout SECS` | Default `60` |

TTL flags (`--nsec-ttl`, `--dnskey-ttl`, …): `negative`, `soa`, `soa-minimum`,
`key` (DNSKEY/CDS only), or a number / `5m` / `1h` / `2d` / `1w`.
NSEC/NSEC3 TTL must equal `min(SOA TTL, SOA.MINIMUM)` unless
`--allow-nonstandard-denial-ttl`.

Require `inception <= now < expiration`. `--jitter` adds a deterministic
nonnegative offset to expiration; total interval including jitter must be
under 2³¹ seconds.

```bash
dwg-dnssec-signer keygen --zone com. --algorithm mldsa44 --role ksk --out-dir keys/
dwg-dnssec-signer ds --key keys/Kcom.+018+12345 --digest sha256 --cds --cdnskey
```

## `verify`

Local consistency only (signatures, coverage, denial, ZONEMD). No recursive
trust. `--publication` requires every published algorithm on every
authoritative RRset. `--multi-alg-rules` requires draft-ietf-dnsop-multi-alg-rules
coverage instead (conflicts with `--publication`). Input must be expanded
text: one RR per line, absolute owners, numeric TTLs.

## Algorithms

8 (RSASHA256), 13/14 (ECDSA), 15 (Ed25519), 16 (Ed448), 18 (ML-DSA-44),
19 (MTL-ML-DSA-44). `--algorithm` / `--digest` accept name or number. RSA
below 2048 bits is unsupported.
