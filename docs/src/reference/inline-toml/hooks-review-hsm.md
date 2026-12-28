# hooks, review, and HSM

Daemon-wide tables that zones may override (`[zones.hooks]`, `[zones.review]`).
HSM is daemon-wide only. Guides: [Review hold](../../guides/review.md),
[HSM keys](../../guides/hsm.md).

## `[hooks]`

Lifecycle / parent HTTP or exec hooks. Zones inherit unless they define
`[zones.hooks]`. Delivery is best-effort; HTTP 200 is **not** a parent-DS
acknowledgement.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `retries` | u32 | `2` | Retry count per endpoint |
| `[[hooks.endpoints]]` | array | required when hooks used | Endpoint list |

### Endpoint (`type` tagged)

**`type = "http"`**

| Key | Default | Description |
|-----|---------|-------------|
| `url` | required | POST URL |
| `timeout_ms` | `10000` | Timeout |
| `events` | `[]` (all) | Event name filter |
| `secret_file` | — | HMAC-SHA256 secret → `X-DWG-Signature: sha256=<hex>` |

**`type = "exec"`**

| Key | Default | Description |
|-----|---------|-------------|
| `argv` | required | Program + args (no shell) |
| `timeout_ms` | `10000` | Timeout |
| `events` | `[]` (all) | Event name filter |

<details>
<summary>Event names</summary>

`key.generated`, `key.claimed_spare`, `key.settime`, `rollover.started`,
`rollover.phase`, `rollover.blocked`, `rollover.parent_ds_needed`,
`rollover.parent_ds_remove_needed`, `rollover.parent_ds_rollback_needed`,
`rollover.parent_ds_remove_rollback_needed`, `rollover.completed`,
`rollover.aborted`, `rollover.rolled_back`, `keys.reloaded`,
`keys.sweep_progress`.

Payload fields include `event`, `zone`, `roll_id`, `phase`, `method`,
`keys[]`, `ds_candidates`, `cds_candidates`, `serial`, `ts`,
`idempotency_key`, `extra`.

</details>

```toml
[hooks]
retries = 2

[[hooks.endpoints]]
type = "http"
url = "http://127.0.0.1:9999/hook"
timeout_ms = 10000
events = ["rollover.parent_ds_needed", "rollover.completed"]
```

---

## `[review]`

Signed-publish gate. Zones inherit unless they define `[zones.review]`. Also
valid under `[[catalogs]]`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `mode` | enum | `off` | `off` \| `script` \| `hold` |
| `argv` | [string] | `[]` | Program + args for `script` (no shell) |
| `timeout_ms` | u64 | `60000` | Must be > 0 for `script` |
| `on_reject` | enum | `discard` | Only `discard` in this release |

Rules:

- `script` and `hold` both require `signing.publish_mode = "periodic"`.
- `script`: exit 0 = approve; non-zero = reject. Spawn failure and timeout fail
  closed.
- `hold`: parks the signed candidate for operator approval via control API /
  UI / `ctl` (no external program).

```toml
[review]
mode = "script"
argv = ["examples/review/approve.sh"]
timeout_ms = 60000
on_reject = "discard"
```

```toml
[review]
mode = "hold"
```

---

## `[hsm]`

PKCS#11 / KMIP / TPM backends. Key files select a backend with `Engine: pkcs11`,
`Engine: kmip`, or `Engine: tpm` plus `Server=` in the BIND `.private`.
Requires Cargo features `hsm-pkcs11` / `hsm-kmip` (or umbrella `hsm`) or
`tpm` (**Linux only; unsupported on macOS**).

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `destroy_on_remove` | bool | `true` | Destroy HSM objects on RemoveOld |
| `[[hsm.pkcs11]]` | array | `[]` | PKCS#11 backends |
| `[[hsm.kmip]]` | array | `[]` | KMIP backends |
| `[[hsm.tpm]]` | array | `[]` | TPM 2.0 backends (Linux only) |

### `[[hsm.pkcs11]]`

| Key | Description |
|-----|-------------|
| `id` | Required unique server id |
| `module` | Required shared-library path (made absolute from config dir) |
| `slot` | Optional slot number |
| `token_label` | Optional token label |
| `pin` | Inline PIN (prefer `pin_file`) |
| `pin_file` | Path to PIN file |

### `[[hsm.kmip]]`

| Key | Default | Description |
|-----|---------|-------------|
| `id` | required | Unique server id |
| `endpoint` | port 5696 | `host:port` |
| `username` / `password` | — | Credentials (`password_file` preferred) |
| `password_file` | — | Password file |
| `tls_ca` | — | PEM CA |
| `tls_client_cert` / `tls_client_key` | — | Client cert (often required by Cosmian) |
| `insecure` | `false` | Lab only |
| `tls_server_name` | — | SNI / cert name |
| `connect_timeout_secs` | `10` | Connect timeout |
| `read_timeout_secs` | `30` | Read timeout |
| `write_timeout_secs` | `30` | Write timeout |
| `pool_size` | `8` | Connection pool size |

### `[[hsm.tpm]]`

**Linux only; unsupported on macOS.** Requires `--features tpm`.
TPM signing is very slow; see [TPM keys](../../guides/tpm.md) for the
measured rate and when a TPM key is practical. The same `[[hsm.tpm]]`
entry can unseal a `keys.redb` KEK (`[zones.keys] kek_tpm`).

| Key | Default | Description |
|-----|---------|-------------|
| `id` | required | Unique server id |
| `device` | `/dev/tpmrm0` | TPM device path (ignored when `tcti` is set) |
| `tcti` | — | Full TCTI string, e.g. `swtpm:host=127.0.0.1,port=2321` |
| `pin` | empty | Optional object auth (empty auth allowed) |
| `pin_file` | — | Path to object auth file |

```toml
[hsm]
destroy_on_remove = true

[[hsm.pkcs11]]
id = "softhsm"
module = "/usr/lib/softhsm/libsofthsm2.so"
pin_file = "secrets/softhsm.pin"

[[hsm.tpm]]
id = "local"
device = "/dev/tpmrm0"
```

See [TPM keys](../../guides/tpm.md).
