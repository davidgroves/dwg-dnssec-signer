# Native install

Three binaries land on `PATH` with every method below (all Experimental —
[Maturity](../appendix/maturity.md)):

- `dwg-dnssec-signer` — offline signer
- `dwg-dnssec-signer-inline` — incremental daemon
- `dwg-dnssec-parent-agent` — parent DS agent

## apt / dnf (GitHub Pages)

Signed repository indexes are published to GitHub Pages after each Release.
apt mirrors `.deb` files under the Pages pool (relative paths); dnf indexes
point at GitHub Release `.rpm` assets.

Pages site: <https://davidgroves.github.io/dwg-dnssec-signer/>

### Debian 13 (trixie)

```bash
curl -fsSL https://davidgroves.github.io/dwg-dnssec-signer/gpg.key \
  | sudo tee /etc/apt/keyrings/dwg-dnssec-signer.asc >/dev/null
sudo curl -fsSL -o /etc/apt/sources.list.d/dwg-dnssec-signer.sources \
  https://davidgroves.github.io/dwg-dnssec-signer/dwg-dnssec-signer-trixie.sources
sudo apt update && sudo apt install dwg-dnssec-signer
```

### Debian Sid

Same as above, but use `dwg-dnssec-signer-sid.sources`.

### RHEL / Alma / Rocky 9

```bash
sudo curl -fsSL -o /etc/yum.repos.d/dwg-dnssec-signer.repo \
  https://davidgroves.github.io/dwg-dnssec-signer/dwg-dnssec-signer-el9.repo
sudo dnf install dwg-dnssec-signer
```

### RHEL / Alma / Rocky 10

Use `dwg-dnssec-signer-el10.repo` instead.

Packages ship **systemd units disabled** (preset). Edit
`/etc/dwg-dnssec-signer/inline.toml`, create a control token if needed, then
`systemctl enable --now dwg-dnssec-signer-inline`. Parent-agent needs
`/etc/dwg-dnssec-signer/parent-agent.env` (see the packaged example under
`/usr/share/doc/dwg-dnssec-signer/`).

Layout:

| Path | Role |
|------|------|
| `/usr/bin/dwg-dnssec-signer*` | Binaries |
| `/etc/dwg-dnssec-signer/` | Config (`inline.toml`, tokens, parent-agent env) |
| `/var/lib/dwg-dnssec-signer/` | State (`StateDirectory`; keys + redb) |
| `/usr/lib/systemd/system/*.service` | Units (disabled by preset) |

System user/group: `dnssec`.

## One-shot `.deb` / `.rpm` from a Release

Without adding a repo:

```bash
# example — pick the asset for your distro/arch from the Release page
sudo dnf install \
  https://github.com/davidgroves/dwg-dnssec-signer/releases/download/v0.10.0/dwg-dnssec-signer-0.10.0-1.el9.x86_64.rpm

curl -fsSL -O \
  https://github.com/davidgroves/dwg-dnssec-signer/releases/download/v0.10.0/dwg-dnssec-signer_0.10.0-1.trixie_amd64.deb
sudo apt install ./dwg-dnssec-signer_0.10.0-1.trixie_amd64.deb
```

## Homebrew (Apple Silicon)

Personal tap ([`davidgroves/homebrew-tap`](https://github.com/davidgroves/homebrew-tap));
the formula is bumped automatically on each GitHub Release from the
`macos-aarch64` tarball.

```bash
brew install davidgroves/tap/dwg-dnssec-signer
```

Apple Silicon only (`depends_on arch: :arm64`). Intel Macs: use
[crates.io](#cratesio) or a Release tarball / container.

TPM DNSSEC signing is **Linux only** and **unsupported on macOS**. The
Homebrew formula and the macOS tarball do not include `--features tpm`.

## crates.io

Requires Rust **1.100+**, a C toolchain, and Make:

```bash
cargo install dwg-dnssec-signer --locked
```

Optional HSM backends need feature flags at build time (`--features hsm`,
`hsm-pkcs11`, or `hsm-kmip`). See [HSM keys](../guides/hsm.md).
TPM keys need `--features tpm` and `libtss2-esys` (**Linux only;
unsupported on macOS**, including this Homebrew formula and the macOS
tarball). See [TPM keys](../guides/tpm.md).
GSS-TSIG needs `--features gssapi` and a system GSSAPI library. Release
tarballs, distro packages, and the GHCR image are built **without** `hsm`,
**without** `tpm`, and **without** `gssapi`; those paths need a source build.

## Release tarballs

Download from
[GitHub Releases](https://github.com/davidgroves/dwg-dnssec-signer/releases):

| Artifact | Platform |
|----------|----------|
| `dwg-dnssec-signer-linux-x86_64.tar.gz` | Linux amd64 |
| `dwg-dnssec-signer-linux-aarch64.tar.gz` | Linux arm64 |
| `dwg-dnssec-signer-macos-aarch64.tar.gz` | macOS Apple Silicon |

```bash
curl -fsSL -o signer.tgz \
  https://github.com/davidgroves/dwg-dnssec-signer/releases/latest/download/dwg-dnssec-signer-linux-x86_64.tar.gz
tar -xzf signer.tgz
sudo install -m 755 dwg-dnssec-signer dwg-dnssec-signer-inline \
  dwg-dnssec-parent-agent /usr/local/bin/
```

On Apple Silicon, prefer the macOS tarball for host-native runs. The container
image is Linux-only; see [Containers](containers.md).

## Shell completions

```bash
dwg-dnssec-signer completion
```

Installs **bash or zsh** completions (from `$SHELL`) for all three shipped
programs. OS packages also drop system completions under
`/usr/share/bash-completion/completions/` and `/usr/share/zsh/site-functions/`.

| Program | Completions cover |
|---------|-------------------|
| `dwg-dnssec-signer` | Offline subcommands (`sign`, `verify`, `keygen`, …) |
| `dwg-dnssec-signer-inline` | `smoke` / `load` / `serve` / `ctl` (and `ctl` subcommands) |
| `dwg-dnssec-parent-agent` | Parent-agent flags |

The user-local installer writes under `~/.local/share/…` and appends a marked
block to `~/.bashrc` or `~/.zshrc`. Open a new shell afterwards.

## systemd (packaged units)

Control and metrics are plain HTTP. Bind them to loopback or put a reverse
proxy in front — see [Control plane and reverse proxy](../deploy/reverse-proxy.md).

Packaged units (disabled until enabled):

- `dwg-dnssec-signer-inline.service` — `serve --config /etc/dwg-dnssec-signer/inline.toml`
- `dwg-dnssec-parent-agent.service` — reads `/etc/dwg-dnssec-signer/parent-agent.env`

Send `SIGTERM` for clean shutdown (or `ctl shutdown --wait`).

## Next steps

- Offline first sign: [Sign a zone offline](../tutorials/offline-sign.md)
- Inline: [Run the inline daemon](../tutorials/inline-minimal.md)
