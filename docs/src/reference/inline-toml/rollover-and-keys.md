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

RFC 8901 Model 2 peer ZSK/SEP + CSYNC support.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `enabled` | bool | `false` | Activates multi-signer features (also true when `peer_dnskeys` is non-empty) |
| `peer_nameservers` | [`host:port`] | `[]` | Forward-compat for DNSKEY evidence |
| `cds_poll_scope` | `owned` \| `off` | — | Parent CDS-poll scope |

### `[[zones.multi_signer.peer_dnskeys]]`

Exactly one of `path` or `presentation` is required.

| Key | Type | Description |
|-----|------|-------------|
| `path` | path | BIND `.key` public DNSKEY |
| `presentation` | string | `flags protocol algorithm base64…` |
| `provider` | string | Optional label |

```toml
[zones.multi_signer]
enabled = true

[[zones.multi_signer.peer_dnskeys]]
path = "peers/other-zsk.key"
provider = "peer-a"
```

---

## `[zones.parent_ds]`

Signer-side parent DS observation. Enabled when any of `servers`, `bootstrap`,
`require_parent_evidence`, `validation`, `parent_zone`, `resolvers`, or
`require_aa` is set.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `servers` | [`host:port`] | `[]` | Parent authoritative addresses (skips NS discovery when set) |
| `tsig` | string | — | TSIG for parent queries |
| `timeout_ms` | u64 | `5000` | Query timeout |
| `require_parent_evidence` | bool | `false` | Reject control `ack` unless parent DS matches (needs `servers` or `bootstrap`) |
| `parent_zone` | string | — | Apex whose NS set is walked when `servers` is empty |
| `bootstrap` | [`host:port`] | `[]` | Where to ask for parent NS/glue |
| `require_aa` | bool | `false` | Reject DS answers without AA |
| `validation` | `off` \| `not_bogus` | `off` | `not_bogus` requires `resolvers` |
| `resolvers` | [`host:port`] | `[]` | Validating recursives for `not_bogus` |

---

## `[zones.dnskey_evidence]`

Always resolved; defaults on.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `servers` | [`host:port`] | `[]` | Authoritative addresses; empty skips NS discovery |
| `tsig` | string | — | TSIG name |
| `timeout_ms` | u64 | `5000` | Query timeout |
| `require_dnskey_evidence` | bool | `true` | Publish-phase advance waits for live DNSKEY evidence |
| `bootstrap` | [`host:port`] | `[]` | Where to ask for NS/glue |
| `require_aa` | bool | `false` | Require AA bit |

---

## `[zones.dsync]`

RFC 9859 generalized NOTIFY. Enabled when `notify`, `resolvers`, or
`endpoints` is set. `notify = true` requires `resolvers` or `endpoints`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `notify` | bool | `false` | Send NOTIFY(CDS) / NOTIFY(CSYNC) after apex changes |
| `resolvers` | [`host:port`] | `[]` | Used for DSYNC lookup |
| `parent_zone` | string | — | Parent apex hint |
| `timeout_ms` | u64 | `5000` | Timeout |
| `delay_ms` | u64 | `0` | Delay before sending |
| `endpoints` | [`host:port`] | `[]` | Static targets; skips DSYNC discovery |
