# dwg-dnssec-signer-inline Helm chart

Kubernetes packaging for [`dwg-dnssec-signer-inline`](https://github.com/davidgroves/dwg-dnssec-signer).

**Helm values are packaging only** (image, PVC, Service, which ConfigMap to
mount). DNSSEC / zone / catalog / ACL policy lives in an **`inline.toml` you
mount** as a ConfigMap. The chart does not generate TOML from values.

Full operator guide (day-2, mental model, probes):
[Helm (Kubernetes)](../../docs/src/deploy/helm.md).

## Prerequisites

- Kubernetes 1.25+
- Helm 3
- A ConfigMap containing key `inline.toml` (required)
- Optional Secret for TSIG / control token / TLS files referenced by that TOML

## Quick start

```bash
kubectl create namespace dnssec

# Policy file (edit paths/ACLs/upstream for your cluster first)
kubectl -n dnssec create configmap signer-config \
  --from-file=inline.toml=./examples/secondary-inline.toml

# Secrets referenced by the TOML (example filenames)
umask 077
openssl rand -hex 32 > /tmp/control.token
openssl rand -base64 32 | tr -d '\n' > /tmp/xfer.b64
kubectl -n dnssec create secret generic signer-secrets \
  --from-file=control.token=/tmp/control.token \
  --from-file=xfer.b64=/tmp/xfer.b64
rm -f /tmp/control.token /tmp/xfer.b64

helm install signer . -n dnssec \
  -f examples/packaging-values.yaml
```

Install fails with a clear error if `config.existingConfigMap` is unset, or if
`replicaCount > 1`.

## Mount map

| Volume | Path | Purpose |
|--------|------|---------|
| ConfigMap (`config.existingConfigMap`) | `/config/inline.toml` | Daemon config (required) |
| PVC `data` | `/data` | `paths.data_root` (redb / state) |
| PVC `keys` | `/keys` | `paths.keys_root` |
| Secret (`secrets.existingSecret`) | `/secrets/*` | `secret_file` / `control_token_file` |
| Secret (`secrets.existingTlsSecret`) | `/tls/*` | XoT / DoQ PEMs |

Match `[paths]` and listen addresses in your TOML to these mounts (see
`examples/secondary-inline.toml`).

## Single replica

Local `state.redb` / `zone.redb` are not shared-safe. Keep `replicaCount: 1`.
Multi-signer Model 2 is separate releases with separate data — not HA replicas.

## Networking

- DNS Service maps port **53** → container **5353** so the nonroot distroless
  image need not bind privileged ports.
- Control / metrics are separate ClusterIP Services; Ingress (optional) fronts
  control only. Put TLS and auth at the proxy.

## Probes

Default liveness/readiness use `GET /health` on the control port. Enable
`control_listen` in the mounted TOML (chart example binds `0.0.0.0:9101`).
