# dwg-dnssec-parent-agent Helm chart

Kubernetes packaging for [`dwg-dnssec-parent-agent`](https://github.com/davidgroves/dwg-dnssec-signer).

The agent has **no TOML**. Mode, parent, children, resolvers, and DSYNC are
Helm values. Tokens and hook HMAC secrets come from a Kubernetes Secret.
The release image is the same GHCR image as the inline signer; this chart
overrides the entrypoint.

Full operator guide: [Helm parent-agent](../../docs/src/deploy/helm-parent-agent.md).

## Prerequisites

- Kubernetes 1.25+
- Helm 3
- Pusher: Secret with `signer.token` and `hook.secret`
- Parental DNS source: validating resolver addresses (`agent.resolvers`)

## Pusher

```bash
kubectl create namespace dnssec
umask 077
# signer control token and hook HMAC secret
kubectl -n dnssec create secret generic parent-agent-secrets \
  --from-file=signer.token=./control.token \
  --from-file=hook.secret=./hook.secret

helm install parent-agent . -n dnssec \
  -f examples/pusher-values.yaml
```

Point signer `[hooks]` at
`http://parent-agent.dnssec.svc:9053/hook`.

## Parental

```bash
helm install parent-agent . -n dnssec \
  -f examples/parental-values.yaml
```

Set `[zones.parent_ds] auto_ack = true` on the child signer. Optional
`dsync.enabled` opens UDP+TCP 5359 for RFC 9859 NOTIFY.

## Single replica

Keep `replicaCount: 1`. Two agents updating the same parent is not HA.

## Image features

Release GHCR is built without `--features hsm` and without `--features gssapi`.
GSS-TSIG needs a source-built image.
