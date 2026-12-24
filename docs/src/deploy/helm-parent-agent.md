# Helm parent-agent (Kubernetes)

In-tree chart: [`charts/dwg-dnssec-parent-agent`](https://github.com/davidgroves/dwg-dnssec-signer/tree/main/charts/dwg-dnssec-parent-agent).
It runs **`dwg-dnssec-parent-agent`** from the same release GHCR image as the
inline signer (`ghcr.io/davidgroves/dwg-dnssec-signer`), with the parent-agent
entrypoint.

The whole project remains **Experimental** — see [Maturity](../appendix/maturity.md).
This chart is packaging for one agent process, not an HA topology.

The inline signer chart stays mount-only TOML ([Helm](helm.md)). The
parent-agent has **no TOML**, so this chart puts agent flags in Helm values.

## Mental model

| Layer | Holds | How you change it |
|-------|--------|-------------------|
| **Helm values** | Mode, parent, children, resolvers, DSYNC, image | `helm upgrade` / values file |
| **Secret** | Signer control token, hook HMAC, optional SIG(0) / GSS keytab | Update the Secret; restart the pod |

Modes: [Parent DS and parent-agent](../guides/parent-ds.md).

## Prerequisites

- Helm 3, Kubernetes 1.25+
- Image pull access to GHCR (or a mirror)
- Pusher: Secret with keys `signer.token` and `hook.secret`
- Parental `--child-source dns`: at least one validating resolver

## Pusher install

```bash
kubectl create namespace dnssec

umask 077
kubectl -n dnssec create secret generic parent-agent-secrets \
  --from-file=signer.token=./control.token \
  --from-file=hook.secret=./hook.secret

helm install parent-agent ./charts/dwg-dnssec-parent-agent -n dnssec \
  -f ./charts/dwg-dnssec-parent-agent/examples/pusher-values.yaml
```

Point the signer mounted TOML at the agent Service:

```toml
[hooks]
retries = 2

[[hooks.endpoints]]
type = "http"
url = "http://parent-agent.dnssec.svc:9053/hook"
secret_file = "/secrets/hook.secret"
events = [
  "rollover.parent_ds_needed",
  "rollover.parent_ds_remove_needed",
]
```

The pod listens on `0.0.0.0:9053`, so pusher mode requires the hook secret.
HTTP 200 from a hook is not an ack.

## Parental install

```bash
helm install parent-agent ./charts/dwg-dnssec-parent-agent -n dnssec \
  -f ./charts/dwg-dnssec-parent-agent/examples/parental-values.yaml
```

Parental mode never calls the signer. Set `[zones.parent_ds] auto_ack = true`
on the child if rolls should complete from parent evidence. `dsync.enabled`
creates a UDP+TCP Service on 5359 for RFC 9859 NOTIFY.

`--cds-poll`, `--csync-poll`, and `--dsync-listen` are parental-only. The
chart refuses those knobs in pusher mode.

## Networking and probes

- **HTTP Service:** ClusterIP `:9053` — `POST /hook` (pusher), `GET /health`,
  `GET /status`, `GET /metrics`.
- **DSYNC Service:** optional, UDP+TCP `:5359`.
- **Probes:** HTTP `GET /health` on the HTTP port (distroless has no `curl`).
- `/metrics` is unauthenticated. Keep the HTTP Service on a management
  network ([Logs and metrics](../operate/observability.md)).

## Secrets and signing

| Material | How the chart passes it |
|----------|-------------------------|
| Signer token | `DWG_SIGNER_TOKEN` from `secrets.existingSecret` |
| Hook HMAC | `--hook-secret-file` mounted at `/secrets/hook.secret` |
| SIG(0) | `secrets.sig0Secret` + `sig0KeyFile` mounted at `/keys` |
| TSIG | `agent.tsig` in values (visible in `helm get values`; prefer SIG(0) files) |
| GSS-TSIG | `secrets.gssSecret`; needs a `--features gssapi` image (release GHCR omits it) |

## Single replica

Keep `replicaCount: 1`. Two agents applying DS UPDATEs to the same parent is
not Kubernetes HA.

## Related

- Chart README: `charts/dwg-dnssec-parent-agent/README.md`
- [Helm (inline signer)](helm.md)
- [Parent DS agent example](../examples/parent-agent.md)
- [Containers](../install/containers.md)
