# Examples

Copy-paste setups for common operator jobs. Tutorials stay minimal first runs;
these pages are the “how do I wire X” recipes. Flag and key detail lives in
[Reference](../reference/conventions.md); deeper policy lives in [Guides](../guides/multi-signer.md).

| Recipe | What you get |
|--------|----------------|
| [Offline KSK + ZSK + CDS](offline-split-keys.md) | Split keys, CDS/CDNSKEY, ZONEMD, verify-after |
| [Offline large zone / spill](offline-large-zone.md) | `genzone`, hard RSS, forced spill |
| [Inline secondary](inline-secondary.md) | Upstream XFR, TSIG, NOTIFY, durable store |
| [Strip and serve unsigned](inline-unsign.md) | `ingress.dnssec=unsign`; lab `bindsigned.` BIND→strip→unsigned; catalog group → template |
| [Periodic publish + ZONEMD](inline-periodic-zonemd.md) | Periodic mode, ZONEMD, review-ready |
| [Lab MERKLE3 ZONEMD (`zonemd-merkle3.`)](inline-merkle3-lab.md) | 100k lab zone, 1 Hz UPDATE, AXFR + verify in tools |
| [Lab key store, PKCS#8, and KeyBundle](inline-keystore-lab.md) | `keys.redb`, PKCS#8 sidecar, `ctl keys-backup`, TPM-sealed `kek_tpm` |
| [Lab CDS SHA-384 (`child.veryfastroll.`)](inline-cds-sha384-lab.md) | KSK-roll CDS uses digest type 4; `dual.` stays SHA-256 |
| [Catalog members](inline-catalog.md) | RFC 9432 catalog + template |
| [Multi-signer (Model 2)](multi-signer.md) | Two providers, peer DNSKEY, CSYNC, parent DS |
| [Air-gapped KSK ceremony](offline-ksk.md) | Online/air-gap KSR→SKR loop |
| [Parent DS agent](parent-agent.md) | Hooks + `dwg-dnssec-parent-agent` |
| [SoftHSM keys](hsm-softhsm.md) | PKCS#11 mint and sign |
| [Review hold](review-hold.md) | Human approve before publish |
| [XFR-over-TLS](xfr-tls.md) | XoT listen + upstream pull |
| [ACME for XoT certs](acme-tls.md) | Let's Encrypt HTTP-01 issue/renew |
| [Control UI behind a proxy](control-proxy.md) | Loopback control + header auth |
| [IdP in front of the control plane](idp-proxy.md) | oauth2-proxy / Authelia → `proxy_auth` |
| [Multi-tenant control authz](../guides/multi-tenant-authz.md) | Catalog/zone-scoped tenant groups on the control plane |

Working TOML in-tree: `examples/inline-multizone.toml`. Interactive compose lab:
[Demo lab walkthrough](../tutorials/demo-lab.md).
