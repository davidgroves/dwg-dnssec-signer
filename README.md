# dwg-dnssec-signer

DNSSEC zone signer for large text master files. Signs from scratch under an
explicit peak-RSS limit (`--memory-limit`). Strips existing RRSIG / NSEC /
NSEC3 / NSEC3PARAM before resigning.

## Install

| Method | Command / artifact |
|--------|--------------------|
| crates.io | `cargo install dwg-dnssec-signer --locked` (Rust 1.89+, C toolchain + Make) |
| Binary | [GitHub Releases](https://github.com/davidgroves/dwg-dnssec-signer/releases): `linux-x86_64`, `linux-aarch64`, `macos-aarch64` |
| Container | `docker pull ghcr.io/davidgroves/dwg-dnssec-signer:latest` |

```bash
cargo install dwg-dnssec-signer --locked

# or binary
curl -fsSL -o signer.tgz \
  https://github.com/davidgroves/dwg-dnssec-signer/releases/latest/download/dwg-dnssec-signer-linux-x86_64.tar.gz
tar -xzf signer.tgz

# or container (linux/amd64 + linux/arm64)
docker run --rm ghcr.io/davidgroves/dwg-dnssec-signer:latest --version
```

On Apple Silicon, prefer the macOS binary for host-native runs. The container
image is Linux only; use `linux/arm64` under Docker Desktop, Colima, or Podman
Machine if you want the image path.

```bash
dwg-dnssec-signer --setup-autocomplete
```

That installs bash or zsh completions for the current shell (`$SHELL`). Open a
new shell afterwards.

## Quick start

```bash
dwg-dnssec-signer keygen \
  --zone example.com. --algorithm ecdsap256sha256 --role csk --out-dir keys/

dwg-dnssec-signer sign \
  --zone example.com. --input example.com.zone --output example.com.signed \
  --key-dir keys/ --denial nsec3 --nsec3-opt-out \
  --memory-limit 8G --tmpdir /var/tmp/signer --stats

dwg-dnssec-signer verify \
  --zone example.com. --input example.com.signed --memory-limit 8G
```

## What it supports

- Algorithms: 8 (RSASHA256), 13/14 (ECDSA), 15 (Ed25519), 16 (Ed448), 18 (ML-DSA-44); `--algorithm` / `--digest` accept name or number
- NSEC and NSEC3 (opt-out, salt, iterations)
- Text masters: `$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`
- BIND `K*.key` / `K*.private` keys
- Subcommands: `sign`, `verify`, `keygen`, `ds`
- Multi-algorithm signing, ZONEMD, CDS/CDNSKEY
- Progress: `--progress-lines`, `--tui`, or `--quiet`

## Sign (essentials)

`sign` needs one apex SOA, apex NS, and usable keys for the chosen algorithms.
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
| `--key-dir` / `--key` | BIND key directory and/or explicit key bases |
| `--serial keep\|increment\|unixtime` | SOA serial policy |
| `--dnskey keep\|drop-foreign` | Zone DNSKEYs already present |
| `--cds` / `--cdnskey` | Emit CDS / CDNSKEY for KSK/CSK |
| `--zonemd sha384\|sha512` | Implies `--order canonical` |
| `--order sectioned\|canonical` | Default `sectioned` |
| `--presorted` | Input already in canonical owner order; skip external sort |
| `--inception` / `--expiration` / `--now` | Absolute (`YYYYMMDDHHMMSS` / unixtime) or relative (`+30d`, `now+1w`; units `s`/`mi`/`h`/`d`/`w`/`mo`/`y`). Default inception=now, expiration=now+30d |
| `--verify-after` | Run publication checks on the staged output before replace |
| `--trust-anchor FILE` | Apex DNSKEY or parent DS (SHA-256/SHA-384); implies `--verify-after` on `sign` |

TTL flags (`--nsec-ttl`, `--dnskey-ttl`, …): `negative`, `soa`, `soa-minimum`,
`key` (DNSKEY/CDS only), or a number / `5m` / `1h` / `2d` / `1w`.
NSEC/NSEC3 TTL must equal `min(SOA TTL, SOA.MINIMUM)` unless
`--allow-nonstandard-denial-ttl`.

Require `inception <= now < expiration`. `--jitter` adds a deterministic
nonnegative offset to expiration (exclusive upper bound); total interval
including jitter must be under 2³¹ seconds.

```bash
dwg-dnssec-signer keygen --zone com. --algorithm mldsa44 --role ksk --out-dir keys/
dwg-dnssec-signer ds --key keys/Kcom.+018+12345 --digest sha256 --cds --cdnskey
```

## Verify

`verify` checks local consistency only (signatures, coverage, denial, ZONEMD).
No recursive trust. `--publication` requires every published algorithm on every
authoritative RRset. Input must be expanded text: one RR per line, absolute
owners, numeric TTLs.

## Limits (v1)

- No incremental re-signing, PKCS#8/PKCS#11, or BIND raw/compressed I/O
- RSA below 2048 bits rejected
- No 32-bit ARM
- Keep key directories private and separate from scratch/output; `keygen`
  creates owner-only private files on Unix and will not overwrite a key pair
