# Example: lab key store, PKCS#8, and KeyBundle

The compose lab serves three standing zones for software-key inventory:

| Zone | What it shows |
|------|----------------|
| `keystore.` | `[zones.keys] backend = "database"` — encrypted `keys.redb` |
| `pkcs8.` | `keygen --key-format pkcs8` — `Engine: pkcs8` + PEM sidecar |
| `keystore-tpm.` | `kek_tpm` sealed to lab **swtpm** (Linux only) |

Live-state dumps (`ctl backup` / restore) stay on `demo.` in
`demo/scripts/27-restart-and-backup.sh`. Operator detail:
[Key store](../guides/key-store.md), [TPM keys](../guides/tpm.md).

## Signer TOML (lab)

```toml
[[zones]]
name = "keystore."

[zones.keys]
backend = "database"
store_path = "/keys/keystore.redb"
kek_file = "/keys/keystore.kek"

[[zones]]
name = "pkcs8."
# file backend; .private has Engine: pkcs8 and Path: to the PEM sidecar

[[zones]]
name = "keystore-tpm."

[zones.keys]
backend = "database"
store_path = "/keys/keystore-tpm.redb"
kek_tpm = "/keys/keystore-tpm.kek.tpm"
kek_tpm_server = "swtpm"
```

Bootstrap (`demo/scripts/44-keystore-pkcs8.sh`) mints the CSKs, imports
`keystore.` / `keystore-tpm.` into `keys.redb`, and writes the PKCS#8
sidecar under `demo/keys/pkcs8/`. `keystore-tpm.` needs the existing
compose `swtpm` service.

## Exercise

```bash
./demo/scripts/00-bootstrap.sh
cd demo && docker compose up --build -d
./scripts/45-keystore-keybundle.sh
```

The script checks that `keys.redb` has no plaintext `PrivateKey:`, AXFR +
verify `keystore.` and `pkcs8.`, runs Mode A1 `ctl keys-backup` /
`keys-restore`, and (Linux) restarts the signer so `keystore-tpm.`
unseals `kek_tpm` against swtpm.

Manual path in the tools shell (`docker compose exec tools bash`):

```bash
lab-dig distribution keystore SOA
lab-dig distribution pkcs8 DNSKEY +dnssec
grep Engine /keys/pkcs8/*.private
```
