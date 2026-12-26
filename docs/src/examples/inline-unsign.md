# Example: strip and serve unsigned

Accept a signed (or unsigned) upstream over XFR, strip DNSSEC meta and apex
DNSKEY/CDS, and **serve unsigned**. Use this for pass-through of a signed
primary when you are not the signing authority, or as the landing mode after
[`go_insecure`](../guides/rollover.md#go-insecure-methodgo_insecure).

For the usual “pull unsigned/signed primary and re-sign with our keys” path,
see [Inline secondary](inline-secondary.md) (`dnssec = "strip_resign"`).

## Lab pipeline: BIND-signed → strip → unsigned distribution

Demo zone `bindsigned.`:

1. **Primary (BIND)** — `dnssec-policy "lab-bindsigned"` (CSK ECDSAP256SHA256);
   AXFR carries DNSKEY / RRSIG / NSEC.
2. **Signer** — static `[[zones]]` with `ingress.dnssec = "unsign"`; strips
   DNSSEC meta and serves unsigned.
3. **Distribution** — secondary of the signer; zone remains unsigned.

Config: `demo/config/primary/named.conf`, `demo/config/signer/inline.toml`,
`demo/config/distribution/named.conf`. Exercise with
`demo/scripts/36-bindsigned-strip.sh`.

## Static zone

```toml
[[zones]]
apex = "example."
# key_dir omitted under unsign (keys_root is not applied)

[zones.ingress]
upstream = "192.0.2.53:53"
upstream_tsig = "xfer.example."
refresh_secs = 60
dnssec = "unsign"

[zones.signing]
resign = false
# zonemd is refused with unsign

[zones.acl]
allow_transfer = ["192.0.2.0/24"]
```

Incompatible with `multi_signer`, `offline_ksk`, and `signing.zonemd`.

## Catalog: signal unsign with a group → template

RFC 9432 group TXT picks a per-member template (draft-axu XFR properties do
**not** carry DNSSEC policy):

| Group TXT (example) | Template | Effect |
|---------------------|----------|--------|
| *(none)* | catalog `template` | Default (usually re-sign) |
| `nsec-group` | `nsec-secondary` | NSEC denial, still re-signs |
| `unsign` / `unsign-group` | `unsigned-secondary` | `ingress.dnssec = "unsign"` |

Catalog membership sketch: [Catalog members](inline-catalog.md).

```toml
[[templates]]
name = "unsigned-secondary"

[templates.ingress]
upstream = "192.0.2.53:53"
dnssec = "unsign"

[templates.signing]
resign = false

[templates.acl]
allow_transfer = ["192.0.2.0/24"]

[[catalogs]]
name = "catalog.example."
template = "signed-secondary"

[catalogs.groups]
"unsign" = "unsigned-secondary"
[catalogs.acl]
allow_transfer = ["192.0.2.0/24"]
```

On the catalog primary:

```text
abc123.zones.catalog.example.        PTR example.com.
group.abc123.zones.catalog.example.  TXT "unsign"
```

Lab: `demo/config/signer/inline.toml` defines `unsigned-secondary` and
`unsign-group`; exercise with `demo/scripts/35-catalog-unsign.sh`.
For a BIND-signed primary that stays stripped end-to-end (including
distribution), use the static `bindsigned.` path above
(`36-bindsigned-strip.sh`).

## Staged exit from DNSSEC

If the zone is still secure at the parent, do **not** flip TOML to `unsign`
while DS remains published. Start a go-insecure roll instead:

```bash
dwg-dnssec-signer-inline ctl rollover-start example.com. --method go_insecure
```

That publishes the CDS delete sentinel, waits for an empty parent DS, soaks
TTL, then strips and lands in durable `unsign`. Details:
[Go insecure](../guides/rollover.md#go-insecure-methodgo_insecure).
