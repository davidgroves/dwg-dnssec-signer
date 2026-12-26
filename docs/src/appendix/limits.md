# Limits and non-goals

## Limits (v1)

- No BIND raw/compressed I/O
- Entire project is experimental and rapidly changing — see [Maturity](maturity.md)
- Inline: SIMPLE ZONEMD needs periodic publish (MERKLE3 may use stream); use
  `--data-dir` and optional `--memory-limit` for large zones; not an
  OpenTelemetry SDK integration
- Inline: DDNS in (`allow_update` / RFC 2136) and DDNS out (`[zones.egress].ddns`)
  are **UNRECOMMENDED**. Prefer AXFR/IXFR plus NOTIFY: a peer that falls behind
  recovers with a full AXFR; a missed DDNS push has no catch-up path. The
  feature stays available and is Track B–gated.
- Inline outbound DNS peers may be hostnames; that is **not recommended**.
  See [Hostname DNS targets](../guides/hostname-targets.md). DNSSEC
  `require` for those lookups is optional and off by default.
- RSA below 2048 bits rejected
- TPM signing (Linux only, algorithms 8 and 13) is serialized and very slow;
  use it for a KSK or a very small, infrequently changing zone. A large zone
  signed from a TPM will not be performant enough. See [TPM keys](../guides/tpm.md).
- TPM-sealed `keys.redb` KEK (`kek_tpm`) stops a stolen disk or backup from
  unlocking software keys. It does not keep those keys out of process memory
  after unlock. Linux only.
- No 32-bit ARM
- `keygen` creates owner-only private files on Unix and will not overwrite a
  key pair

## Not documented as supported (product out of scope)

- Kubernetes Operators / CRDs / multi-replica HA for the inline signer (the
  in-tree Helm charts are single-replica packaging — [Helm](../deploy/helm.md),
  [Helm parent-agent](../deploy/helm-parent-agent.md))
- Rate limiting
- `dnssec-signzone` flag compatibility
- Vendoring SoftHSM/Cosmian as product APIs (use external packages/images)
- Translating the full demo compose into a production reference architecture
- OIDC inside the control listener (front it with oauth2-proxy or Authelia;
  [IdP recipe](../examples/idp-proxy.md); lab: `demo/scripts/40-oidc-up.sh`)

Design rationale for the offline path: [`NOTES.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/NOTES.md).
