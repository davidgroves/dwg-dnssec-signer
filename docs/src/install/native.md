# Native install

Three binaries land on `PATH` with every method below:

- `dwg-dnssec-signer` — offline signer (supported)
- `dwg-dnssec-signer-inline` — experimental incremental daemon
- `dwg-dnssec-parent-agent` — experimental parent DS agent

## crates.io

Requires Rust **1.89+**, a C toolchain, and Make:

```bash
cargo install dwg-dnssec-signer --locked
```

Optional HSM backends need feature flags at build time (`--features hsm`,
`hsm-pkcs11`, or `hsm-kmip`). See [HSM keys](../guides/hsm.md).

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
dwg-dnssec-signer --setup-autocomplete
```

Installs bash or zsh completions for the current shell (`$SHELL`). Open a new
shell afterwards. (This targets the offline binary’s clap completions.)

## systemd sketch (inline)

Control and metrics are plain HTTP. Bind them to loopback or put a reverse
proxy in front — see [Control plane and reverse proxy](../deploy/reverse-proxy.md).

```ini
# /etc/systemd/system/dwg-dnssec-signer-inline.service
[Unit]
Description=dwg-dnssec-signer-inline (experimental)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=dnssec
Group=dnssec
Environment=DWG_CONTROL_TOKEN_FILE=/etc/dwg-dnssec-signer/control.token
ExecStart=/usr/local/bin/dwg-dnssec-signer-inline serve \
  --config /etc/dwg-dnssec-signer/inline.toml
Restart=on-failure
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Use a dedicated user, keep `key_dir` / `paths.data_root` on durable disk, and
prefer redb (`paths.data_root`) over MemoryStore for anything you cannot
rebuild. Send `SIGTERM` for clean shutdown (or `ctl shutdown --wait`).

## Next steps

- Offline first sign: [Sign a zone offline](../tutorials/offline-sign.md)
- Inline: [Run the inline daemon](../tutorials/inline-minimal.md)
