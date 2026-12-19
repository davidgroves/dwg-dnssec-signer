# Security

This software is **not expected for production use** at present. The entire
project is Experimental and likely to change rapidly (offline, inline, and
`dwg-dnssec-parent-agent`). Component stance and relative stability:
[Maturity](maturity.md).

Full reporting process, scope, and supported versions:
[`SECURITY.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/SECURITY.md).

Operator-relevant reminders:

- Keep key directories private and separate from scratch/output.
- Prefer loopback `control_listen`; break-glass tokens auto-mint to a `0600`
  file there. Do not enable `control_token_auto` on non-loopback binds unless
  you accept a world-reachable control plane. Enable proxy auth only behind
  a header-rewriting proxy ([reverse proxy](../deploy/reverse-proxy.md),
  [IdP recipe](../examples/idp-proxy.md)). Tenant control-plane groups
  ([multi-tenant authz](../guides/multi-tenant-authz.md)) hide other
  customers’ zones on the API/UI; they do not scope DNS AXFR or Prometheus.
- Do not paste real private keys, tokens, or production zone data into issues.
