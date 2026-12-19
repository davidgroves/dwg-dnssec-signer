# Publish modes and stores

## Zone store

Indexes live behind a `ZoneStore`: in-memory by default, or durable **redb**
under `--data-dir` / per-zone `data_dir` / `paths.data_root` (`zone.redb`
holds data, denial, RRSIGs, published generation tables, and the IXFR
journal). Stores written with redb 2 (pre-0.5.x) cannot be opened by redb 5 —
delete the `data_dir` / `state.redb` and rebootstrap from zonefile or upstream
AXFR.

Optional `[daemon].memory_limit` is a current-RSS serving bound. When set, every zone
must use redb; MemoryStore is refused. The daemon samples `inline_rss_bytes`
(current RSS). If that exceeds `memory_limit`, it logs `memory.limit_exceeded`
with `action=serving` and keeps answering SOA / IXFR / AXFR. The cgroup limit
must stay above `memory_limit`. Prefer redb for anything you cannot
rebuild — see [recovery](../operate/day2.md).

## Publish mode

- **`stream` (default):** each UPDATE, resign tick, or successful upstream
  refresh advances the secondary-visible SOA, journal, and NOTIFY/DDNS
  immediately. Fine for labs / tiny zones; can fan out many small IXFR+NOTIFY
  under UPDATE storms.
- **`periodic`:** mutations apply to a working store; SOA / AXFR / IXFR and
  egress wait until `publish_interval` (or `ctl publish`). SIMPLE ZONEMD and
  review gates require periodic mode.

**Highly recommended** for production and distributor-fed zones: `periodic`
with a **short** `publish_interval` (especially `1s`) so secondaries see at
most about one coalesced publish per second. That also fits
`signing.serial_policy = "unixtime"` (native 1 Hz); `unixtime` with `stream`
falls back to `last+1` under bursts and prints a config warning.

Signed SOA serial policies (`keep` / `increment` / `unixtime` / `yyyymmdd`)
are configured via `signing.serial_policy` (default `increment`) and share
logic with offline `--serial`.

Under a memory cap, periodic publish uses durable published tables instead of
an in-RAM zone clone. Cutover applies the pending `SignedDiff` into those
tables (sync touched working rows into `pdata` / `pnsecs` / `pnsec3s` /
`prrsigs`) so large zones avoid an O(n) full copy on every publish interval.
A full working→published copy still runs for:

- the first published generation (seed)
- ingress AXFR replace (`journal_reset`)
- restart recovery when working is ahead of published but the in-RAM pending
  change list was lost (empty diff)

Candidate promote and MemoryStore published views keep a full snapshot/copy.

## Apex TXT and ZONEVERSION

Optional signer-owned apex TXT (`[[zones.apex_txt]]`) rewrites on unsigned
ingest using the persisted upstream SOA serial. ZONEVERSION (RFC 9660) and
optional draft BACKEND-SERIAL are documented in the introduction-era README
material now split across tutorials; see also [Standards](standards.md).
