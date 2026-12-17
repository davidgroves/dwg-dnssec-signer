# dwg-dnssec-signer

DNSSEC zone signer for large text master files. Signs from scratch under an
explicit peak-RSS limit (`--memory-limit`). Strips existing RRSIG / NSEC /
NSEC3 / NSEC3PARAM before resigning.

**Operator documentation:** this README (install / quick starts) plus the
[GitHub Pages book](https://davidgroves.github.io/dwg-dnssec-signer/)
(source under [`docs/`](docs/src/SUMMARY.md); build with `mdbook build`).

**Experimental** and likely to change rapidly — not for production use.
See [SECURITY.md](SECURITY.md) and the
[maturity contract](docs/src/appendix/maturity.md).

## Install

| Method | Command / artifact |
|--------|--------------------|
| apt (Debian 13 / Sid) | Signed repo on GitHub Pages — see below |
| dnf (RHEL / Alma / Rocky 9–10) | Signed repo on GitHub Pages — see below |
| `.deb` / `.rpm` (one-shot) | [GitHub Releases](https://github.com/davidgroves/dwg-dnssec-signer/releases) assets |
| crates.io | `cargo install dwg-dnssec-signer --locked` (Rust 1.100+, C toolchain + Make) |
| Homebrew (Apple Silicon) | `brew install davidgroves/tap/dwg-dnssec-signer` |
| Binary tarball | [GitHub Releases](https://github.com/davidgroves/dwg-dnssec-signer/releases): `linux-x86_64`, `linux-aarch64`, `macos-aarch64` |
| Container | `docker pull ghcr.io/davidgroves/dwg-dnssec-signer:latest` |
| Helm (inline) | `charts/dwg-dnssec-signer-inline` — mount your own `inline.toml`; see [Helm](docs/src/deploy/helm.md) |

Installs three **experimental** binaries: offline `dwg-dnssec-signer`,
`dwg-dnssec-signer-inline`, and `dwg-dnssec-parent-agent`. Release tarballs,
packages, and the GHCR image include all three (image default entrypoint is
the offline signer). Offline one-shot signing is the most stable surface
(still needs stronger correctness assurance); the inline daemon and
parent-agent are rapidly evolving.

```bash
# apt — Debian 13 (trixie); Sid: use dwg-dnssec-signer-sid.sources
curl -fsSL https://davidgroves.github.io/dwg-dnssec-signer/gpg.key \
  | sudo tee /etc/apt/keyrings/dwg-dnssec-signer.asc >/dev/null
sudo curl -fsSL -o /etc/apt/sources.list.d/dwg-dnssec-signer.sources \
  https://davidgroves.github.io/dwg-dnssec-signer/dwg-dnssec-signer-trixie.sources
sudo apt update && sudo apt install dwg-dnssec-signer

# dnf — RHEL / Alma / Rocky 9; el10: use dwg-dnssec-signer-el10.repo
sudo curl -fsSL -o /etc/yum.repos.d/dwg-dnssec-signer.repo \
  https://davidgroves.github.io/dwg-dnssec-signer/dwg-dnssec-signer-el9.repo
sudo dnf install dwg-dnssec-signer

# one-shot package from a Release (pick distro/arch asset; version example)
sudo dnf install \
  https://github.com/davidgroves/dwg-dnssec-signer/releases/download/v0.5.3/dwg-dnssec-signer-0.5.3-1.el9.x86_64.rpm
# curl -fsSL -O …/dwg-dnssec-signer_0.5.3-1~trixie_amd64.deb && sudo apt install ./…

cargo install dwg-dnssec-signer --locked

curl -fsSL -o signer.tgz \
  https://github.com/davidgroves/dwg-dnssec-signer/releases/latest/download/dwg-dnssec-signer-linux-x86_64.tar.gz
tar -xzf signer.tgz

docker run --rm ghcr.io/davidgroves/dwg-dnssec-signer:latest --version
docker run --rm --entrypoint dwg-dnssec-signer-inline \
  ghcr.io/davidgroves/dwg-dnssec-signer:latest --help

# bash/zsh completions for offline, inline, and parent-agent
dwg-dnssec-signer --setup-autocomplete
```

Packages ship systemd units **disabled** by preset; config under
`/etc/dwg-dnssec-signer/`. Details: [Native install](docs/src/install/native.md) ·
[Containers](docs/src/install/containers.md) ·
[Helm (Kubernetes)](docs/src/deploy/helm.md).

## Quick start (offline)

```bash
dwg-dnssec-signer keygen \
  --zone example.com. --algorithm ecdsap256sha256 --role csk --out-dir keys/

dwg-dnssec-signer sign \
  --zone example.com. --input example.com.zone --output example.com.signed \
  --key-dir keys/ --denial nsec3optout \
  --memory-limit 8G --tmpdir /var/tmp/signer --stats --tui

dwg-dnssec-signer verify \
  --zone example.com. --input example.com.signed --memory-limit 8G
```

`--tui` opens a full-screen progress dashboard for the signing process (phases,
RSS, CPU). Omit it for a single status line on a TTY, or use `--progress-lines`
/ `--quiet` instead.

Full tutorial: [Sign a zone offline](docs/src/tutorials/offline-sign.md).

## What it supports

- Algorithms: 8, 13/14, 15, 16, 18 (ML-DSA-44), 19 (MTL-ML-DSA-44)
- Denial modes: NSEC, NSEC3, NSEC3 opt-out (`nsec3optout`); salt / iterations; text masters with `$GENERATE`
- BIND `K*.key` / `K*.private`; optional PKCS#8; optional HSM (`--features hsm`)
- Subcommands: `sign`, `verify`, `keygen`, `ds`, `settime`, `rollover`, `ksk`, `genzone`
- Optional air-gapped KSK ceremony (`ksk` / `sign --skr`; see [offline-ksk guide](docs/src/guides/offline-ksk.md))
- Experimental incremental daemon: multi-zone, catalogs, redb, control UI,
  Prometheus / OTLP

## Documentation map

| Topic | Link |
|-------|------|
| Tutorials | [docs/src/tutorials/](docs/src/tutorials/) |
| Install / containers | [docs/src/install/](docs/src/install/) |
| Reverse proxy / TLS | [docs/src/deploy/](docs/src/deploy/) |
| Logs, metrics, backup | [docs/src/operate/](docs/src/operate/) |
| TOML GitOps + overrides | [docs/src/configure/](docs/src/configure/) |
| CLI / TOML / ctl reference | [docs/src/reference/](docs/src/reference/) |
| Rollover, multi-signer, catalogs, HSM | [docs/src/guides/](docs/src/guides/) |
| Interactive lab | [DEMO_LAB.md](DEMO_LAB.md), [demo/README.md](demo/README.md) |
| Standards | [STANDARDS.md](STANDARDS.md) |
| Build / test (contributors) | [DEVELOPMENT.md](DEVELOPMENT.md) |
| Release gates | [RELEASE.md](RELEASE.md) |
| Maturity | [docs/src/appendix/maturity.md](docs/src/appendix/maturity.md) |
| Design notes | [NOTES.md](NOTES.md) |

Annotated inline config: [`examples/inline-multizone.toml`](examples/inline-multizone.toml).

```bash
dwg-dnssec-signer-inline serve --config examples/inline-multizone.toml
```

## Limits (v1)

- No BIND raw/compressed I/O; no `dnssec-signzone` flag compatibility
- Entire project is experimental and rapidly changing (see [maturity](docs/src/appendix/maturity.md)); RSA below 2048 bits rejected; no 32-bit ARM
- Keep key directories private and separate from scratch/output

## Security

Report issues (ideally with a fix PR) via [SECURITY.md](SECURITY.md).
