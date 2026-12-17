# Catalogs and templates

RFC 9432 catalog zones drive member add/remove in the inline daemon.

## Templates

Named `[[templates]]` carry denial mode, signing timers, listen TSIG, ingress
upstream, and egress NOTIFY/DDNS peers. Multiple catalogs may share template
names with different defaults.

## Catalogs

Each `[[catalogs]]` picks a default `template`. Optional `groups` map catalog
group TXT values to another template. Member PTR RRs
(`<unique>.zones.$CATZ`) add/remove member zones at load and after catalog
updates.

## XFR properties (draft-axu)

Per catalog, `[catalogs.xfr_properties]` with `enabled = true` consumes
primaries / notify / allow-transfer / allow-query / apex groups RRs. Overlay
order: member → group → apex → template. Without `allow-transfer`, member
AXFR/IXFR is denied. `allow_override = false` ignores catalog overlays
(logged).

TLSA under a labeled `primaries` name selects XoT (and XoQ when
`[daemon.quic]` is set). On `allow-transfer`, plain TXT = TSIG key names;
`tls:`-prefixed TXT = mTLS client identities.

Copy-paste sketch: [Catalog members example](../examples/inline-catalog.md).
Working TOML: `examples/inline-multizone.toml`. Lab script:
`demo/scripts/05-catalog-add-member.sh`.
