# dwg-dnssec-signer

Memory-bounded DNSSEC zone signer in Rust for very large zones (for example
`comzone/com.txt`, ~25 GB / ~160M names). Signs from scratch under an
explicit peak-RSS limit; existing DNSSEC meta-records in the input are
stripped.

Why and how the signer stays within RSS while remaining fast:
[NOTES.md](NOTES.md). Build, test, and layout: [DEVELOPMENT.md](DEVELOPMENT.md).
Agent conventions: [AGENTS.md](AGENTS.md).

## Features

- Algorithms: 8 (RSASHA256), 13/14 (ECDSA), 15 (Ed25519), 16 (Ed448), 18 (ML-DSA-44)
- NSEC and NSEC3 (opt-out, salt, iterations)
- Explicit `--memory-limit` (peak RSS); spill for sort runs and NSEC3 tuples
- Text master files including `$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`
- BIND `K*.key` / `K*.private` key files (including alg 18 seed format)
- Subcommands: `sign`, `verify`, `keygen`, `ds`
- Multi-algorithm signing, ZONEMD, CDS/CDNSKEY
- Progress: line mode (`--progress-lines`), TUI (`--tui`), or `--quiet`

## Install

Release tags (`v0.1.0`, …) publish to crates.io, attach GitHub Release binaries,
and push a multi-arch container via Actions. Bump `version` in `Cargo.toml` to
match the tag (without the leading `v`) before tagging.

| Artifact | Notes |
|----------|--------|
| crates.io | `cargo install dwg-dnssec-signer --locked` (needs Rust 1.89+, C toolchain + Make) |
| `dwg-dnssec-signer-linux-x86_64.tar.gz` | glibc, x86_64 |
| `dwg-dnssec-signer-linux-aarch64.tar.gz` | glibc, aarch64 (native ARM runners) |
| `dwg-dnssec-signer-macos-aarch64.tar.gz` | Apple Silicon |
| `ghcr.io/davidgroves/dwg-dnssec-signer` | distroless/cc, `linux/amd64` + `linux/arm64` |

```bash
# From crates.io (source build)
cargo install dwg-dnssec-signer --locked

# Binary (example)
curl -fsSL -o signer.tgz \
  https://github.com/davidgroves/dwg-dnssec-signer/releases/latest/download/dwg-dnssec-signer-linux-x86_64.tar.gz
tar -xzf signer.tgz

# Container
docker pull ghcr.io/davidgroves/dwg-dnssec-signer:latest
docker run --rm ghcr.io/davidgroves/dwg-dnssec-signer:latest --version
```

`--version` shows the release tag on tagged builds, or a short commit hash on
ordinary checkouts (same idea as uv-dynamic-versioning).

### macOS containers

There is no useful native macOS container image for this CLI. On Apple Silicon,
run the **linux/arm64** GHCR image under Docker Desktop, Colima, or Podman
Machine. For host-native performance and RSS behaviour, use the macOS aarch64
binary from the release instead.

## Build

Use Rust 1.89+ with a native C compiler and Make. On Raspberry Pi 4/5 use
64-bit Raspberry Pi OS (`aarch64-unknown-linux-gnu`) and `build-essential`.
On Apple Silicon use Xcode Command Line Tools and an ARM-native Rust toolchain
(`aarch64-apple-darwin`), not a Rosetta shell. The same command builds on
x86_64 Linux. No CPU flags are needed.

```bash
cargo build --release --locked
./target/release/dwg-dnssec-signer --version
```

The AArch64 parser uses NEON for full 16-byte blocks, with a portable fallback.
Native Mac and Pi performance and RSS are **unverified**; see
[DEVELOPMENT.md](DEVELOPMENT.md) for the device checks.

To cut a release: set `Cargo.toml` `version` to `X.Y.Z`, then push a tag
`vX.Y.Z` (for example `git tag v0.1.0 && git push origin v0.1.0`). The Release
workflow publishes crates.io, builds the three binaries, pushes the distroless
image to GHCR, and creates the GitHub Release.

crates.io auth: set repository secret `CARGO_REGISTRY_TOKEN` for the first
publish (API token from crates.io). After that crate exists, prefer Trusted
Publishing on crates.io for workflow `release.yml` (owner
`davidgroves`, repo `dwg-dnssec-signer`); the job then uses OIDC and the secret
is optional.

## Quick start

```bash
./target/release/dwg-dnssec-signer keygen \
  --zone example.com. --algorithm ecdsap256sha256 --role csk --out-dir keys/

./target/release/dwg-dnssec-signer sign \
  --zone example.com. --input example.com.zone --output example.com.signed \
  --key-dir keys/ --denial nsec3 --nsec3-opt-out \
  --memory-limit 8G --tmpdir /var/tmp/signer --stats

./target/release/dwg-dnssec-signer verify \
  --zone example.com. --input example.com.signed --memory-limit 8G
```

## Publication and verification

`sign` requires one apex SOA, an apex NS RRset and a viable signing plan.
Before parsing, it resolves the signing clock, checks key ownership and
lifecycle dates, and selects active signers per published algorithm. A
single published role covers both DNSKEY and ordinary data. With both roles
published, the SEP keys sign DNSKEY/CDS/CDNSKEY and the other keys sign the
data. `--dnskey keep` cannot introduce an uncovered algorithm.

The CLI writes a private sibling of the destination, checks worker completion,
counts and RSS, and syncs the file before atomic replacement. A failure before
replacement leaves the previous zone intact. The destination must be a
writable regular file or absent, not a symlink. Replacement preserves existing
Unix permission bits, not inode identity or ownership.

- `verify` checks **local consistency**: signatures and validity times,
  authoritative coverage, denial links and bitmaps, and supported ZONEMD
  digests. `--now` selects the verification clock. No external trust is implied.
- `verify --publication` additionally requires a valid signature from every
  published algorithm on every authoritative RRset. This is a publication
  policy, not a recursive resolver's acceptance rule.
- `sign --verify-after` runs those publication checks on the staged file
  using the signing clock. Without it, full verification is not automatic.
- `--trust-anchor FILE` on either command requires a matching approved key
  to **sign the apex DNSKEY RRset**. Supply independently obtained apex DNSKEY
  or parent DS records (SHA-256 or SHA-384). On `sign` this implies
  `--verify-after`. No DNS queries are made.

Verification expects expanded text, one RR per line, with explicit absolute
owners, numeric TTLs and absolute name targets. It rejects directives,
inherited owners and multiline notation. Anchor records may omit the TTL.

Run as a dedicated unprivileged account. Keep the key directory private and
separate from scratch and output. `keygen` creates owner-only private files
on Unix and refuses to overwrite either half of a pair. Restrict access to
`--stats` logs: they include full input, output and key paths, tags and flags.

## Memory and spill

`--memory-limit` bounds **peak process RSS** (not kernel page cache). Default
`auto` is about half of physical RAM (Linux honors cgroup limits; macOS uses
`hw.memsize`). If the resolved limit
is below 1 GiB, `sign` and `verify` warn once on stderr and continue.
Behaviour below 1 GiB is untested. `--quiet` does not suppress this warning.
At 1 GiB and above on Linux and macOS the process high-water RSS is checked
before publication, including any staged verification. An overshoot or an
unavailable high-water measurement fails the run;
this is not an OS allocation cap. A single owner or job too large for a
bounded workspace can also fail explicitly.

Large zones spill sorted runs and NSEC3 hash tuples under `--tmpdir`
(must be empty, or pass `--start-clean`). Contents are removed when the run finishes unless
`--skip-clean` (prints the retained path). Without `--tmpdir`, a unique
directory under `$TMPDIR` is used. Use a dedicated, private scratch directory:
`--start-clean` removes its contents. Do not place input, included files,
anchors, keys or output there. On Linux `--direct-io` requests aligned
`O_DIRECT` I/O for scratch files, not the input or published output. It fails
on unsupported filesystems (including tmpfs); it does not retry buffered.
macOS uses buffered scratch I/O and rejects `--direct-io` before cleanup.

The hard scale gate is signing `comzone/com.txt` with NSEC3 opt-out under
`--memory-limit 8G`. See [DEVELOPMENT.md](DEVELOPMENT.md) for the benchmark
script and the 1 GiB sign/verify parity gate.

## Sign options (common)

| Flag | Notes |
|------|--------|
| `--denial nsec\|nsec3` | Default `nsec3` |
| `--nsec3-opt-out` | Skip insecure delegations in the NSEC3 chain |
| `--nsec3-salt` / `--nsec3-iterations` | Hex salt; iterations default `0` (RFC 9276) |
| `--nsec-ttl` / `--nsec3param-ttl` | NSEC/NSEC3 TTL, default `negative` = lesser of SOA TTL and SOA MINIMUM (RFC 9077); NSEC3PARAM follows it (`nsec`) |
| `--dnskey-ttl` / `--cds-ttl` / `--zonemd-ttl` | DNSKEY and ZONEMD default to the SOA TTL (RFC 8976 §3.1 for ZONEMD); CDS/CDNSKEY follow DNSKEY (`dnskey`). `key` takes the TTL from the `.key` files (lowest among published keys; SOA TTL if none has one) |
| `--key-dir` / `--key` | BIND key directory and/or explicit key bases |
| `--serial keep\|increment\|unixtime` | SOA serial policy |
| `--dnskey keep\|drop-foreign` | How to treat DNSKEYs already in the zone |
| `--cds` / `--cdnskey` | Emit CDS / CDNSKEY for KSK/CSK |
| `--zonemd sha384\|sha512` | Implies `--order canonical` |
| `--order sectioned\|canonical` | Default sectioned (names then NSEC3 chain) |
| `--presorted` | Assert canonical input order; skip external sort |
| `--inception` / `--expiration` / `--now` | Absolute (`YYYYMMDDHHMMSS` / unixtime) or BIND-style relative (`+30d`, `-1h`, `now+1w`; units `s`/`mi`/`h`/`d`/`w`/`mo`/`y`). Relatives are vs `--now` (or wall clock for `--now` itself). Default inception=now, expiration=now+30d |

TTL values: `negative`, `soa`, `soa-minimum`, `key` (DNSKEY/CDS only), or a number / `5m` / `1h` / `2d` / `1w`.

Both commands require the NSEC/NSEC3 TTL to equal `min(SOA TTL, SOA.MINIMUM)`
([RFC 9077 §3](https://www.rfc-editor.org/rfc/rfc9077#section-3)). Higher
**or lower** values require `--allow-nonstandard-denial-ttl` and generate a
warning. The covering RRSIG TTL and Original TTL still have to match. This
restriction does not apply to NSEC3PARAM. `--dnskey-ttl` applies to the
entire published DNSKEY RRset, including retained keys; dependent TTLs follow
the resolved value unless overridden.

Existing apex ZONEMD records are replaced when `--zonemd` is requested and
removed with a warning otherwise. `--order canonical` interleaves the body
and NSEC3 owners even without a digest. `--presorted` checks the expanded
input owner order after stripping old denial records and signatures; a
decrease is an error. `[stats.records].sorted` counts retained records sent
to the external sort before deduplication, or zero for `--presorted`.

Signing requires `inception <= now < expiration`. `--jitter` is a nonnegative
number of seconds added deterministically to expiration (exclusive upper
bound). The interval including jitter must be shorter than 2³¹ seconds.

```bash
dwg-dnssec-signer keygen --zone com. --algorithm mldsa44 --role ksk --out-dir keys/
dwg-dnssec-signer ds --key keys/Kcom.+018+12345 --digest sha256 --cds --cdnskey
```

## Limitations (v1)

- No incremental re-signing, PKCS#8/PKCS#11 keys, or BIND raw/compressed I/O
- RSA keys below 2048 bits are rejected (`aws-lc-rs`)
- No 32-bit ARM support. System and per-core TUI CPU bars are Linux-only;
  process CPU time is available on both Linux and macOS.
