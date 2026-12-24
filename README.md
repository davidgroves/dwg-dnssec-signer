# dwg-dnssec-signer

DNSSEC zone signer for large text master files. Signs from scratch under an
explicit peak-RSS limit (`--memory-limit`). Strips existing RRSIG / NSEC /
NSEC3 / NSEC3PARAM before resigning.

**Operator documentation:** the
[GitHub Pages book](https://davidgroves.github.io/dwg-dnssec-signer/)
(source under [`docs/`](docs/src/SUMMARY.md); build with `mdbook build`).
This README is a landing page only.

**Experimental** — not for production use. See [SECURITY.md](SECURITY.md) and
the [maturity contract](docs/src/appendix/maturity.md).

## Install

| Method | Command / artifact |
|--------|--------------------|
| apt (Debian 13 / Sid) | Signed repo — [Native install](docs/src/install/native.md) |
| dnf (RHEL / Alma / Rocky 9–10) | Signed repo — [Native install](docs/src/install/native.md) |
| `.deb` / `.rpm` (one-shot) | [GitHub Releases](https://github.com/davidgroves/dwg-dnssec-signer/releases) |
| crates.io | `cargo install dwg-dnssec-signer --locked` |
| Homebrew (Apple Silicon) | `brew install davidgroves/tap/dwg-dnssec-signer` |
| Binary tarball | [GitHub Releases](https://github.com/davidgroves/dwg-dnssec-signer/releases) |
| Container | `docker pull ghcr.io/davidgroves/dwg-dnssec-signer:latest` |
| Helm (inline) | [Helm](docs/src/deploy/helm.md) |
| Helm (parent-agent) | [Helm parent-agent](docs/src/deploy/helm-parent-agent.md) |

Three experimental binaries: `dwg-dnssec-signer`, `dwg-dnssec-signer-inline`,
and `dwg-dnssec-parent-agent`. Details (systemd, paths, containers):
[Native install](docs/src/install/native.md) ·
[Containers](docs/src/install/containers.md).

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

Full tutorial: [Sign a zone offline](docs/src/tutorials/offline-sign.md).

## Documentation map

| Topic | Link |
|-------|------|
| Tutorials | [docs/src/tutorials/](docs/src/tutorials/) |
| Install / containers | [docs/src/install/](docs/src/install/) |
| Deploy / operate / configure | [docs/src/deploy/](docs/src/deploy/), [operate/](docs/src/operate/), [configure/](docs/src/configure/) |
| CLI / TOML / ctl reference | [docs/src/reference/](docs/src/reference/) |
| Guides (rollover, multi-signer, …) | [docs/src/guides/](docs/src/guides/) |
| Limits / maturity | [limits](docs/src/appendix/limits.md), [maturity](docs/src/appendix/maturity.md) |
| Interactive lab | [demo/README.md](demo/README.md), [DEMO_LAB.md](DEMO_LAB.md) |
| Standards | [STANDARDS.md](STANDARDS.md) |
| Build / test | [DEVELOPMENT.md](DEVELOPMENT.md) |
| Release gates | [RELEASE.md](RELEASE.md) |
| Design notes | [NOTES.md](NOTES.md) |

Annotated inline config: [`examples/inline-multizone.toml`](examples/inline-multizone.toml).

## Security

Report issues (ideally with a fix PR) via [SECURITY.md](SECURITY.md).
