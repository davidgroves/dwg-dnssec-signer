# Rollover and key linkage

Zone-level tables for automatic / supervised rolls, offline KSK, multi-signer
peers, parent DS observation, DSYNC, and DNSKEY evidence. Operator workflows:
[Key and algorithm rollover](../../guides/rollover.md),
[Offline KSK](../../guides/offline-ksk.md),
[Multi-signer](../../guides/multi-signer.md),
[Parent DS](../../guides/parent-ds.md).

## `[zones.rollover]`

Also valid as `[templates.rollover]` (a **table**, not `[[templates.rollover]]`).

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `strategy` | enum | `manual` | `manual` \| `supervised` \| `automatic` \| `lab_fast` |
| `auto_advance` | bool | preset | Advance when gates pass |
| `zsk_interval_secs` / `ksk_interval_secs` | u64 | preset | Schedule intervals; `0` disables |
| `method_zsk` / `method_ksk` | string | preset | Rollover method name (`zsk_pre_publication`, …) |
| `resign_percent` | u8 | preset | Resign completion threshold |
| `purge_deleted_keys` | bool | `true` | Unlink key files at RemoveOld |
| `history_max` | usize | `10` | Finished rolls retained |
| `mint_policy` | enum | preset | `always_mint` \| `prefer_spare` \| `require_spare` |
| `min_spare_zsk` / `min_spare_ksk` | usize | preset | Alert threshold; `0` disables |
| `checks` | [string] | preset | Named roll checks |

<details>
<summary>`[zones.rollover.timing]` and `[zones.rollover.gates]`</summary>

**Timing** (all `u32` seconds): `ttl_dnskey`, `ttl_ds`, `ttl_data`,
`signature_validity`, `propagation_delay`, `publish_safety`, `retire_safety`,
`parent_registration_delay`.

Inline apex DNSKEY, CDS, and CDNSKEY use `ttl_dnskey` (default 3600 when
timing is unset). A TTL-only change publishes and resigns those RRsets.

**Gates** (optional policy strings per stage): `start`, `propagation`,
`resign`, `parent_ds`, `parent_ds_remove`, `trust_anchor`, `remove_old`,
`skr` (opt-in offline KSK coverage).

</details>

```toml
[zones.rollover]
strategy = "supervised"
auto_advance = true
method_zsk = "zsk_pre_publication"
history_max = 10
```

---

## `[zones.keys]`

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `backend` | `files` \| `database` | `files` | BIND `key_dir`, or multi-zone `keys.redb` |
| `store_path` | path | `{paths.keys_db}` | Database path when `backend = "database"` |
| `kek_file` | path | generated `keys.kek` | Disk KEK for database envelope encryption |
| `kek_tpm` | path | — | TPM-sealed KEK blob. Linux only; needs `--features tpm` and `[[hsm.tpm]]` |
| `kek_tpm_server` | string | sole TPM id | `[[hsm.tpm]]` id for `kek_tpm` |

`kek_file` and `kek_tpm` are mutually exclusive. A TPM-sealed KEK makes a
copied database useless without the originating chip; unlocked software keys
still live in process memory. See [Key store](../../guides/key-store.md).

## `[zones.offline_ksk]`

Strict opt-in. A path alone does not enable SKR-based DNSKEY signatures.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Enable SKR-based DNSKEY signatures |
| `skr_path` | path | `{key_dir}/.dwg-skr.json` | SKR presentation file |
| `warn_before_secs` | u64 | `21*86400` | Warn when coverage drops below |
| `min_coverage_secs` | u64 | `0` | Required remaining coverage |

```toml
[zones.offline_ksk]
enabled = true
# skr_path = "keys/example/.dwg-skr.json"
```

---

## `[zones.multi_signer]`

RFC 8901 Model 2 peer ZSK/SEP + CSYNC support. Optional **NS merge** owns apex
NS (+ in-bailiwick glue) as a per-provider union; join/leave recipes
auto-advance from parent and peer observation (`ctl ms-*` acks remain an
override). See [Multi-signer guide](../../guides/multi-signer.md).

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Activates multi-signer features (also true when `peer_dnskeys` / `ns_merge` is set) |
| `ns_merge` | bool | `false` | Daemon owns apex NS as local ∪ peer (also implied by `local_ns` / `peer_ns`) |
| `peer_nameservers` | [`hostname`] | `[]` | Legacy shorthand; participates in merge **only** when `ns_merge` / structured NS is on |
| `cds_poll_scope` | `owned` \| `off` | — | Parent CDS-poll scope |
| `step_timeout` | u64 | `86400` | Seconds a parent/peer wait may last before the recipe stalls (`0` disables) |
| `peer_poll_timeout_ms` | u64 | `0` | Peer poll timeout; `0` uses `[daemon].multi_signer_peer_poll_cap_ms` |
| `csync_ttl` | u32 | `3600` | Apex CSYNC TTL |

### `[[zones.multi_signer.local_ns]]` / `[[zones.multi_signer.peer_ns]]`

| Key | Type | Description |
|-----|------|-------------|
| `name` | string | Absolute NS hostname |
| `provider` | string | Ownership label (`local` default for `local_ns`; **required** for `peer_ns`) |
| `a` / `aaaa` | [`ip`] | In-bailiwick glue (presentation) |
| `ttl` | u32 | NS/glue TTL (default 3600) |

### `[[zones.multi_signer.peer_dnskeys]]`

Exactly one of `path` or `presentation` is required.

| Key | Type | Description |
|-----|------|-------------|
| `path` | path | BIND `.key` public DNSKEY |
| `presentation` | string | `flags protocol algorithm base64…` |
| `provider` | string | Optional label |

TOML seeds always advertise peer SEP CDS/CDNSKEY. To keep a SEP in DNSKEY
after the peer withdraws CDS, import it with `ctl peer-dnskey-add
--publish-cds false` (or REST `publish_cds: false`).

```toml
[zones.multi_signer]
enabled = true
ns_merge = true

[[zones.multi_signer.local_ns]]
name = "ns0.example."
a = ["192.0.2.1"]

[[zones.multi_signer.peer_ns]]
name = "ns1.example."
provider = "peer-a"
a = ["192.0.2.2"]

[[zones.multi_signer.peer_dnskeys]]
path = "peers/other-zsk.key"
provider = "peer-a"
```

---

## `[zones.parent_ds]`

Signer-side parent DS observation. Enabled when any of `servers`, `bootstrap`,
`require_parent_evidence`, `validation`, `parent_zone`, `resolvers`,
`require_aa`, or `auto_ack` is set.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `servers` | [`host:port`] | `[]` | Parent authoritative addresses (skips NS discovery when set). Names allowed, **not recommended** ([hostname targets](../../guides/hostname-targets.md)) |
| `tsig` | string | — | TSIG for parent queries |
| `timeout_ms` | u64 | `5000` | Query timeout |
| `require_parent_evidence` | bool | `false` | Reject control `ack` unless parent DS matches (needs `servers` or `bootstrap`) |
| `parent_zone` | string | — | Apex whose NS set is walked when `servers` is empty |
| `bootstrap` | [`host:port`] | `[]` | Where to ask for parent NS/glue. Names allowed, **not recommended** |
| `require_aa` | bool | `false` | Reject DS answers without AA |
| `validation` | `off` \| `not_bogus` | `off` | `not_bogus` requires `resolvers` |
| `resolvers` | [`host:port`] | `[]` | Validating recursives for `not_bogus`. Names allowed, **not recommended** |
| `auto_ack` | bool | `false` | Ack parent DS waits (incl. rollback waits) once parent evidence matches; for parents run by a parental agent that never calls the signer. Needs `servers` or `bootstrap` |
| `auto_ack_interval_secs` | u64 | `10` | Minimum seconds between `auto_ack` parent probes per zone (min 1) |

---

## `[zones.dnskey_evidence]`

Always resolved; defaults on.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `servers` | [`host:port`] | `[]` | Authoritative addresses; empty skips NS discovery. Names allowed, **not recommended** ([hostname targets](../../guides/hostname-targets.md)) |
| `tsig` | string | — | TSIG name |
| `timeout_ms` | u64 | `5000` | Query timeout |
| `require_dnskey_evidence` | bool | `true` | Publish-phase advance waits for live DNSKEY evidence |
| `bootstrap` | [`host:port`] | `[]` | Where to ask for NS/glue. Names allowed, **not recommended** |
| `require_aa` | bool | `false` | Require AA bit |

---

## `[zones.dsync]`

RFC 9859 generalized NOTIFY. Enabled when `notify`, `resolvers`, or
`endpoints` is set. `notify = true` requires `resolvers` or `endpoints`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `notify` | bool | `false` | Send NOTIFY(CDS) / NOTIFY(CSYNC) after apex changes |
| `resolvers` | [`host:port`] | `[]` | Used for DSYNC lookup. Names allowed, **not recommended** ([hostname targets](../../guides/hostname-targets.md)) |
| `parent_zone` | string | — | Parent apex hint |
| `timeout_ms` | u64 | `5000` | Timeout |
| `delay_ms` | u64 | `0` | Delay before sending |
| `endpoints` | [`host:port`] | `[]` | Static targets; skips DSYNC discovery. Names allowed, **not recommended**; NOTIFY goes to every A/AAAA |
| `report_agent` | string | — | RFC 9567 agent domain on outgoing DSYNC NOTIFY (EDNS Report-Channel). The parental agent uses it for error report queries |
