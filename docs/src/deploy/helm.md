# Helm (Kubernetes)

In-tree chart: [`charts/dwg-dnssec-signer-inline`](https://github.com/davidgroves/dwg-dnssec-signer/tree/main/charts/dwg-dnssec-signer-inline).
It runs **`dwg-dnssec-signer-inline`** from the release GHCR image
(`ghcr.io/davidgroves/dwg-dnssec-signer`), with a durable StatefulSet and
Services for DNS, control, and metrics.

The whole project remains **Experimental** — see [Maturity](../appendix/maturity.md).
This chart is packaging for the inline daemon, not a Kubernetes Operator and
not an HA topology.

## Mental model

| Layer | Holds | How you change it |
|-------|--------|-------------------|
| **Helm values** | Image, PVC size, Service type, which ConfigMap/Secret to mount | `helm upgrade` / packaging values file |
| **Mounted `inline.toml`** | Zones, catalogs, ACLs, denial, signing, HSM, hooks | Edit the ConfigMap (or the file that feeds it), then reload/restart |

**Helm = how the signer runs in the cluster. TOML = what it signs and how.**

The chart does **not** generate TOML from values, does **not** accept zone
policy as `--set`, and will **fail install** if `config.existingConfigMap` is
unset. ClusterDNS names in that TOML (`upstream`, `notify`) are accepted
with a warning; prefer Pod/Service IPs
([Hostname DNS targets](../guides/hostname-targets.md)). That is intentional: the daemon’s config language is the same on bare
metal, compose, and Kubernetes ([GitOps TOML](../configure/toml-gitops.md)).

## What operators should expect

Most Helm charts encode app config as values (`--set zone=…`). This one does
not. Day-2 looks like:

| Task | Do this | Not this |
|------|---------|----------|
| Change zone / ACL / denial | Edit the ConfigMap’s `inline.toml`; `ctl reload` or restart as needed | `helm upgrade --set zones…` |
| Bump image | `helm upgrade` with a new `image.tag` | Expect signing policy to live in `helm get values` |
| Rotate TSIG / control token | Update the Secret; restart if required | Put secrets only in Helm values |
| Scale out | Keep **one** replica; use multi-signer peers as separate releases if needed | `replicaCount: 3` for HA |
| Lose a PVC | Restore backup / re-bootstrap — keys and redb are durable state | Treat the pod as disposable/stateless |

**Why mount-only TOML**

- One config language everywhere; docs and examples stay authoritative.
- Catalogs, multi-signer, HSM, and hooks stay expressible without an endless
  `values.yaml`.
- Policy review is a normal TOML / ConfigMap diff, not Helm values archaeology.

**Trade-offs**

- `helm install` alone is not enough: create the ConfigMap (and usually a
  Secret) first.
- `helm get values` will not show zones or ACLs — look at the ConfigMap.
- GitOps typically tracks **two** objects (HelmRelease + ConfigMap/Secret).
- Paths and listen addresses in TOML must match the chart mounts, or the pod
  crash-loops; the chart will not rewrite your file.

## Prerequisites

- Helm 3, Kubernetes 1.25+
- Image pull access to GHCR (or a mirror)
- Your own `inline.toml` (start from the chart’s
  `examples/secondary-inline.toml` or [Inline secondary](../examples/inline-secondary.md))

## Install

```bash
kubectl create namespace dnssec

# 1) Policy ConfigMap (required)
kubectl -n dnssec create configmap signer-config \
  --from-file=inline.toml=./charts/dwg-dnssec-signer-inline/examples/secondary-inline.toml

# 2) Secrets referenced by that TOML
umask 077
openssl rand -hex 32 > /tmp/control.token
openssl rand -base64 32 | tr -d '\n' > /tmp/xfer.b64
kubectl -n dnssec create secret generic signer-secrets \
  --from-file=control.token=/tmp/control.token \
  --from-file=xfer.b64=/tmp/xfer.b64
rm -f /tmp/control.token /tmp/xfer.b64

# 3) Chart (packaging values only)
helm install signer ./charts/dwg-dnssec-signer-inline -n dnssec \
  -f ./charts/dwg-dnssec-signer-inline/examples/packaging-values.yaml
```

Edit the example TOML before any real deployment: upstream/NOTIFY addresses, ACL
CIDRs (use your Pod/peer Service ranges, not the demo lab `10.66.0.0/24`), and
key directories on the keys PVC.

## Mount map

| Mount | Path in pod | Purpose |
|-------|-------------|---------|
| ConfigMap (`config.existingConfigMap`) | `/config/inline.toml` | Full daemon config |
| PVC `data` | `/data` | `paths.data_root` — **must persist** |
| PVC `keys` | `/keys` | `paths.keys_root` — **must persist** |
| Secret (`secrets.existingSecret`) | `/secrets/…` | `secret_file` / `control_token_file` |
| Secret (`secrets.existingTlsSecret`) | `/tls/…` | XoT / DoQ PEMs when enabled |

Expected listens for the default chart ports (nonroot image binds high ports;
the DNS Service maps **53 → 5353**):

```toml
[daemon]
listen = "0.0.0.0:5353"
metrics_listen = "0.0.0.0:9100"
control_listen = "0.0.0.0:9101"
control_token_file = "/secrets/control.token"

[paths]
data_root = "/data"
keys_root = "/keys"
```

## Networking and probes

- **DNS:** Service `…-dns` (UDP + TCP). Prefer `LoadBalancer` / MetalLB when
  secondaries or primaries outside the cluster need `:53`.
- **Control / metrics:** separate ClusterIP Services; optional Ingress fronts
  control only. Terminate TLS and auth at a reverse proxy — see
  [Control plane and reverse proxy](reverse-proxy.md). Prometheus `/metrics`
  has no auth; keep the metrics Service cluster-local. Empty `[daemon.authz]`
  lists grant read+operator to any proxied identity.
- **Probes:** HTTP `GET /health` on the control port (distroless has no
  `dig`/`curl`). Keep `control_listen` enabled when using the chart defaults.

## Shutdown and memory

- `terminationGracePeriodSeconds` defaults to **150** so SIGTERM can drain TCP
  (~`max(2 × tcp_idle, 60s)`) and flush dirty periodic publish — see
  [Reload, shutdown, recovery](../operate/day2.md).
- Kubernetes `resources.limits.memory` is a **cgroup** limit (page cache
  counts). Daemon `daemon.memory_limit` is a current-**RSS** serving bound:
  over-limit logs `memory.limit_exceeded` and the process keeps serving.
  Keep the cgroup limit above `memory_limit`. With a daemon limit set, every
  zone must use redb under `paths.data_root`.

## Single replica and backups

Do not run multiple replicas against one data volume. Multi-signer Model 2 is
independent signers (separate releases / PVCs), not Kubernetes HA — see
[Multi-signer](../guides/multi-signer.md).

Back up the data and keys PVCs like a database ([Backup and restore](../operate/backup-restore.md)).

## Parent-agent

`dwg-dnssec-parent-agent` ships in the same image but is **not** part of this
chart. Install the sibling chart
[`charts/dwg-dnssec-parent-agent`](https://github.com/davidgroves/dwg-dnssec-signer/tree/main/charts/dwg-dnssec-parent-agent)
and point `[hooks]` in the mounted TOML at its Service — see
[Helm parent-agent](helm-parent-agent.md) and
[Parent DS and parent-agent](../guides/parent-ds.md).

## Related

- Chart README: `charts/dwg-dnssec-signer-inline/README.md`
- [Containers](../install/containers.md)
- [Listeners and addressing](listeners.md)
- [Inline TOML reference](../reference/inline-toml.md)
