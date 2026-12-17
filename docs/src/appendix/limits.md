# Limits and non-goals

## Limits (v1)

- No BIND raw/compressed I/O
- Entire project is experimental and rapidly changing — see [Maturity](maturity.md)
- Inline: SIMPLE ZONEMD needs periodic publish (MERKLE3 may use stream); use
  `--data-dir` and optional `--memory-limit` for large zones; not an
  OpenTelemetry SDK integration
- RSA below 2048 bits rejected
- No 32-bit ARM
- `keygen` creates owner-only private files on Unix and will not overwrite a
  key pair

## Not documented as supported (product out of scope)

- Kubernetes Operators / CRDs / multi-replica HA for the inline signer (the
  in-tree Helm chart is single-replica packaging — [Helm](../deploy/helm.md))
- Rate limiting
- `dnssec-signzone` flag compatibility
- Vendoring SoftHSM/Cosmian as product APIs (use external packages/images)
- Translating the full demo compose into a production reference architecture
- OIDC inside the control listener (front it with oauth2-proxy or Authelia;
  [IdP recipe](../examples/idp-proxy.md); lab: `demo/scripts/40-oidc-up.sh`)

Design rationale for the offline path: [`NOTES.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/NOTES.md).
