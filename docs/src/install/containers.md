# Containers

## Release image (GHCR)

```text
ghcr.io/davidgroves/dwg-dnssec-signer
```

Tags: `latest`, `X.Y`, and exact `X.Y.Z` (no `v` prefix). Platforms:
`linux/amd64`, `linux/arm64`. The release image is built without `--features
hsm`, without `--features tpm`, and without `--features gssapi`.

The image is **distroless** (`gcr.io/distroless/cc-debian13:nonroot`) and
ships all three binaries under `/usr/local/bin`. Default `ENTRYPOINT` is the
**offline** signer.

```bash
docker pull ghcr.io/davidgroves/dwg-dnssec-signer:latest
docker run --rm ghcr.io/davidgroves/dwg-dnssec-signer:latest --version

docker run --rm --entrypoint dwg-dnssec-signer-inline \
  ghcr.io/davidgroves/dwg-dnssec-signer:latest --help

docker run --rm --entrypoint dwg-dnssec-parent-agent \
  ghcr.io/davidgroves/dwg-dnssec-signer:latest --help
```

There is no `EXPOSE`, `VOLUME`, or `CMD` in the release Dockerfile. You mount
config, keys, and data yourself. Health for the control plane is
`GET /health` when `control_listen` is enabled.

### Offline sign (volume mounts)

```bash
docker run --rm \
  -v "$PWD/zones:/zones:ro" \
  -v "$PWD/keys:/keys:ro" \
  -v "$PWD/out:/out" \
  -v "$PWD/tmp:/tmp/signer" \
  ghcr.io/davidgroves/dwg-dnssec-signer:latest \
  sign --zone example.com. \
    --input /zones/example.com.zone --output /out/example.com.signed \
    --key-dir /keys --denial nsec3optout \
    --memory-limit 8G --tmpdir /tmp/signer --stats
```

### Inline daemon (entrypoint override)

```bash
docker run --rm \
  --entrypoint dwg-dnssec-signer-inline \
  -v "$PWD/config:/config:ro" \
  -v "$PWD/data:/data" \
  -v "$PWD/keys:/keys" \
  -p 5353:5353/tcp -p 5353:5353/udp \
  -p 9100:9100 -p 9101:9101 \
  -e DWG_CONTROL_TOKEN \
  ghcr.io/davidgroves/dwg-dnssec-signer:latest \
  serve --config /config/inline.toml
```

Point `[paths]` in the TOML at the mounted directories. Bind control/metrics to
addresses the container actually listens on (often `0.0.0.0` inside the
network namespace), and terminate TLS + auth at a reverse proxy on the host —
see [Control plane and reverse proxy](../deploy/reverse-proxy.md).

For Kubernetes, use the in-tree Helm charts: inline daemon
([Helm](../deploy/helm.md), mount your own `inline.toml`) and parent-agent
([Helm parent-agent](../deploy/helm-parent-agent.md)).

### Minimal compose (illustrative)

Not the demo lab. One service + optional Caddy:

```yaml
services:
  signer:
    image: ghcr.io/davidgroves/dwg-dnssec-signer:latest
    entrypoint: ["dwg-dnssec-signer-inline"]
    command: ["serve", "--config", "/config/inline.toml"]
    volumes:
      - ./config:/config:ro
      - ./data:/data
      - ./keys:/keys
    ports:
      - "5353:5353/tcp"
      - "5353:5353/udp"
    environment:
      DWG_CONTROL_TOKEN_FILE: /run/secrets/control_token
```

## Release image vs lab image

| | Release (`Dockerfile`) | Demo lab (`demo/Dockerfile.signer`) |
|--|------------------------|-------------------------------------|
| Base | distroless Debian 13 | `debian:bookworm-slim` + tools |
| Runtime user | distroless `nonroot` (uid 65532) | `dwg`; compose `DWG_LAB_UID` / `DWG_LAB_GID` (default 1000) |
| Default entrypoint | offline signer | `inline serve …` |
| HSM features | not enabled in release CI image | built with `--features hsm,tpm` (TPM Linux only) |
| Purpose | shipping artifact | interactive compose lab |

Do not treat `demo/docker-compose.yml` as a production architecture. For the
lab walkthrough see [Demo lab](../tutorials/demo-lab.md).

## From-source image

`Dockerfile.source` builds with `rust:1.100-bookworm` into the same distroless
runtime. Use it for local image builds when release artifacts are unavailable.

## Apple Silicon note

Prefer the macOS native binary for host runs. Under Docker Desktop / Colima /
Podman Machine, pull `linux/arm64` if you want the Linux image path.
