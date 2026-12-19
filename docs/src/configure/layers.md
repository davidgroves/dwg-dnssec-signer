# Config layers and overrides

Three layers feed the running inline daemon:

```mermaid
flowchart TB
  toml[GitOps TOML declared]
  catalog[Catalog DNS derived]
  state[state.redb live state]
  keys[key_dir on disk]
  zone[(zone.redb RR data)]
  toml --> runtime[Effective behaviour]
  catalog --> runtime
  state --> runtime
  keys --> runtime
  zone --> runtime
```

| Layer | Holds | How operators change it |
|-------|-------|-------------------------|
| TOML | Listeners, zones, templates, catalogs, denial/signing, hooks, review, HSM | Edit file + soft reload / restart |
| Catalog DNS | Member add/remove, optional XFR property overlays | Update catalog zone at the primary |
| `state.redb` | Strategy overrides, roll state/history/schedule, publish block/freeze, API keys, catalog member claim order | Control API / `ctl` / Web UI; catalog sync writes claims |
| `key_dir` | BIND key pairs / PKCS#8 / HSM stubs | `keygen`, mint API, rollover |
| `zone.redb` | RRs, denial, RRSIGs, journal | Ingest / UPDATE / resign — **not** in backup dump |

`state.redb` lives at `{paths.data_root}/state.redb` (or
`[daemon.control_store].data_dir`). Legacy `{data_root}/control/control.redb`
is migrated on open.

## Precedence highlights

- **Rollover strategy:** TOML `[zones.rollover]` is the configured baseline.
  `ctl rollover-strategy-set` / `PUT …/rollover/strategy` writes a durable
  override in `state.redb` that **wins over TOML** and survives soft reload.
  `DELETE` / `rollover-strategy-clear` removes it. Offline CLI uses
  `{key_dir}/.dwg-strategy.json` instead when there is no live store.
- **CLI serve overrides** (listen, metrics, control token, log level, …)
  re-apply on every soft reload and win over the TOML values for those knobs.
- **Publish gates:** `block` / `freeze` / resign pause are live state, not TOML.
- **Live config view:** `ctl live-config <apex>` /
  `GET /v1/zones/{apex}/live-config` shows the effective gates/strategy/roll.
- **Break-glass advance:** `ctl rollover-advance --jfdi '<reason>'` forces the
  next phase; recorded on the roll (`jfdi_used` / event `rollover.jfdi`).

## Parent DS ack

An HTTP 200 from a `[hooks]` endpoint is **not** an ack. Use
`ctl rollover-ack --kind parent_ds_seen` or run `dwg-dnssec-parent-agent`.
See [Parent DS and parent-agent](../guides/parent-ds.md).

## Review hold

`[review] mode = "hold"` parks a signed candidate until UI/`ctl` approve or
reject — another live gate on top of TOML. See [Review hold](../guides/review.md).
