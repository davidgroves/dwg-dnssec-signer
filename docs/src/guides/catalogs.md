# Catalogs and templates

RFC 9432 catalog zones drive member add/remove in the inline daemon.

## Templates

Named `[[templates]]` carry denial mode, signing timers, listen TSIG, ingress
upstream, and egress NOTIFY/DDNS peers. Multiple catalogs may share template
names with different defaults. Template `upstream` / `notify` / `ddns` may
use DNS names; applying a member warns and names are not recommended
([Hostname DNS targets](hostname-targets.md)). Catalog property `primaries`
/ `notify` stay A/AAAA addresses from the catalog zone.

## Catalogs

Each `[[catalogs]]` picks a default `template`. Optional `groups` map catalog
group TXT values to another template. Member PTR RRs
(`<unique>.zones.$CATZ`) add/remove member zones at load and after catalog
updates.

If two catalogs advertise the same member, or a catalog advertises a name
already served as a static zone, the daemon keeps the existing instance
(RFC 9432 §5.2). Among catalogs, the owner is the oldest catalog that
advertised the member to this daemon. Later claims are ignored. When that
owner drops the member, the oldest catalog that still advertises it takes
over. Each ignored claim logs WARNING `catalog.member_clash`.

Claim order is written to **`state.redb` on disk**, the same live-state file
used for rollover and API keys. The file is
`{paths.data_root}/state.redb`, or `[daemon.control_store].data_dir` if that
is set. After a process restart the daemon reloads that ledger, so the same
catalog remains owner even if `[[catalogs]]` order in TOML has changed.

If neither `paths.data_root` nor `[daemon.control_store].data_dir` is set,
`state.redb` is not opened. Claims then live only in memory, and a restart
re-observes on-disk catalogs. On that cold start, catalogs are scanned in
TOML order only to decide who is observed first on that boot. Catalog setups
normally set `paths.data_root`, so the ledger is on disk.

### Signalling denial / unsign via groups

RFC 9432 group TXT is the supported way to pick a policy per member:

| Group TXT (example) | Template | Effect |
|---------------------|----------|--------|
| *(none)* | catalog `template` | Default (lab: NSEC3 opt-out + `strip_resign`) |
| `nsec-group` | `nsec-secondary` | NSEC denial, still re-signs |
| `unsign-group` | `unsigned-secondary` | `ingress.dnssec = "unsign"` — strip and serve unsigned |

Put `group.<unique>.zones.$CATZ TXT "unsign-group"` next to the member PTR.
Lab: `demo/scripts/25-catalog-groups-nsec.sh` (NSEC) and
`demo/scripts/35-catalog-unsign.sh` (unsign). Recipe:
[Strip and serve unsigned](../examples/inline-unsign.md).

## XFR properties (draft-axu)

Per catalog, `[catalogs.xfr_properties]` with `enabled = true` consumes
primaries / notify / allow-transfer / allow-query / apex groups RRs. Overlay
order: member → group → apex → template. Without `allow-transfer`, member
AXFR/IXFR is denied. `allow_override = false` ignores catalog overlays
(logged).

TLSA under a labeled `primaries` name selects XoT (and XoQ when
`[daemon.quic]` is set). On `allow-transfer`, plain TXT = TSIG key names;
`tls:`-prefixed TXT = mTLS client identities.

These properties do **not** carry DNSSEC policy (`strip_resign` / `unsign`).
That stays on the template (selected by group TXT as above). Inventing a
custom draft-axu property for dnssec would be non-portable; prefer groups →
template.

Copy-paste sketch: [Catalog members example](../examples/inline-catalog.md).
Working TOML: `examples/inline-multizone.toml`. Lab script:
`demo/scripts/05-catalog-add-member.sh`.
