# Backup and restore

Inline backup dumps **operator and key state**, not the full signed zone
database. Zone RRs, denial, RRSIGs, and the IXFR journal live in per-zone
`zone.redb` and are expected to be **re-fetched from the primary** after
restore.

A live-state store must exist (`paths.data_root` or
`[daemon.control_store].data_dir`); otherwise backup fails.

## What is in a dump (`SignerDump` v1)

| Included | Excluded by design |
|----------|--------------------|
| TOML text (if started with `--config`; optional omit) | Per-zone `zone.redb` data / denial / RRSIGs / journal |
| Live state from `state.redb`: publish gates, roll state/history/schedule, strategy overrides, hashed API keys, catalog member claim order, API-created tenant groups | Scratch / candidate redb under `data_dir/candidate/` |
| Regular files in each zone `key_dir` (base64); skips `.dwg-*` sidecars | — |

Default dumps **omit** `*.private` and `*.pem`. Pass
`redact_secrets=false` (REST) or `ctl backup --include-secrets` when the
dump must restore private keys. A dump with secrets is key material: store
it like `key_dir`.

For **encrypted, dual-credential** private-key transport between signers, use
the sealed [`KeyBundle`](../guides/key-store.md) (`keys backup` / `keys restore`)
instead of relying on cleartext dump key maps.

```mermaid
flowchart LR
  dump[SignerDump]
  dump --> toml[TOML text]
  dump --> state[state.redb rows]
  dump --> keys[key_dir files]
  zone[(zone.redb)] -.->|not in dump| primary[Re-fetch from primary]
```

## Backup

```bash
# Default: live state + public keys; private material omitted
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" \
  backup -o signer.dump

# Include private keys (treat the file as secret):
dwg-dnssec-signer-inline ctl backup -o signer.dump --include-secrets

# Omit TOML as well:
dwg-dnssec-signer-inline ctl backup -o signer.dump --no-toml
```

REST: `GET /v1/backup?include_toml=&redact_secrets=` (admin).
`redact_secrets` defaults to **true**. Pass `redact_secrets=false` to
include private keys. Without `-o`, `ctl backup` writes to stdout.

## Restore

```bash
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" \
  restore signer.dump

# also replace the on-disk TOML (sets restart_required):
dwg-dnssec-signer-inline ctl restore signer.dump --apply-toml
```

Behaviour:

- Refuses while a rollover is active unless `--force`.
- Writes key files into live `key_dir`, imports live state, refreshes in-memory
  gates.
- `--apply-toml` atomically replaces the config file and reports
  `restart_required: true` — restart the process to load the new TOML fully
  where soft reload cannot.
- Report fields: `zones_restored`, `api_keys`, `keys_written`, `toml_written`,
  `restart_required`.

REST: `POST /v1/restore` (admin) with the JSON dump body.

## Operator checklist

1. Back up dumps on a schedule; keep `key_dir` ACLs tight.
2. Separately ensure upstreams can AXFR/IXFR the unsigned zone after restore.
3. Prefer clean shutdown before planned restores.
4. After `--apply-toml`, restart when `restart_required` is set.
5. Lab exercise: `demo/scripts/27-restart-and-backup.sh`.

Also back up whatever holds your GitOps TOML if you omit TOML from dumps
(`--no-toml`) — that is often the preferred GitOps split: config in git, dump
for live state + keys.
