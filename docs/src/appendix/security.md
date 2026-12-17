# Security

This software is **not expected for production use** at present. The entire
project is Experimental and likely to change rapidly (offline, inline, and
`dwg-dnssec-parent-agent`). Component stance and relative stability:
[Maturity](maturity.md).

Full reporting process, scope, and supported versions:
[`SECURITY.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/SECURITY.md).

Operator-relevant reminders:

- Keep key directories private and separate from scratch/output.
- Do not expose `control_listen` without a token; enable proxy auth only behind
  a header-rewriting proxy ([reverse proxy](../deploy/reverse-proxy.md),
  [IdP recipe](../examples/idp-proxy.md)).
- Do not paste real private keys, tokens, or production zone data into issues.
