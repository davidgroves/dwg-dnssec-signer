# Key store and sealed transport (Experimental)

Pluggable DNSSEC key inventory with optional encrypted `keys.redb`, plus
dual-credential sealed `KeyBundle` backups for moving software private keys
between signers.

**Maturity:** Experimental — rapid change; do not treat as Supported.

## Backends

| Backend | Config | Behaviour |
|---------|--------|-----------|
| `files` (default) | `key_dir` / `paths.keys_root` | BIND `K*.key` / `.private` (unchanged) |
| `database` | `[zones.keys] backend = "database"` | Multi-zone `keys.redb`; software secrets envelope-encrypted |

```toml
[paths]
data_root = "/var/lib/signer"
keys_root = "/var/lib/signer/keys"
keys_db = "/var/lib/signer/keys.redb"

[[zones]]
name = "example.com."
key_dir = "/var/lib/signer/keys/example.com"

[zones.acl]
allow_transfer = ["127.0.0.0/8", "::1/128"]

[zones.keys]
backend = "database"
kek_file = "/var/lib/signer/keys.kek"
# Or seal the KEK to a TPM so a stolen disk or backup cannot unlock keys.redb:
# kek_tpm = "/var/lib/signer/keys.kek.tpm"
# kek_tpm_server = "local"
```

With `backend = "database"`, the daemon loads from `keys.redb` and **mirrors**
into `key_dir` so rollover / settime file APIs keep working.

`kek_file` stores the KEK on disk. `kek_tpm` seals that KEK to a TPM
(`--features tpm`, **Linux only**). First open creates the sealed blob;
later opens unseal it. A copied `keys.redb` plus blob is useless without
the originating TPM. After unlock, software DNSSEC keys are in process
memory, so this does not stop a dump of the running signer. Use KeyBundle
to move software keys to another host. See [TPM keys](tpm.md).

HSM (`Engine: pkcs11|kmip`), TPM (`Engine: tpm`, Linux only), and `Engine: offline` stubs are inventory rows /
refs only — private material stays in the token or on the air gap.

## Keytag uniqueness

Key tags must be unique across a zone’s local inventory (any algorithm), the
same hard gate as peer DNSKEY validation (`local keytag collision`). Import,
`put`, and sealed restore **refuse** clashes; `--replace` only overwrites the
same zone+algorithm+tag id.

## Import / export

```bash
# Offline
dwg-dnssec-signer keys import --zone example.com. --from-dir ./keys \
  --backend database --keys-db /var/lib/signer/keys.redb --kek-file keys.kek

dwg-dnssec-signer keys export --zone example.com. --out-dir ./export \
  --backend database --keys-db /var/lib/signer/keys.redb --kek-file keys.kek

dwg-dnssec-signer keys migrate --zone example.com. \
  --from-backend files --from-key-dir ./keys \
  --to-backend database --to-keys-db /var/lib/signer/keys.redb --kek-file keys.kek

# TPM-sealed KEK (Linux, --features tpm)
dwg-dnssec-signer keys import --zone example.com. --from-dir ./keys \
  --backend database --keys-db /var/lib/signer/keys.redb \
  --kek-tpm /var/lib/signer/keys.kek.tpm --kek-tpm-server local \
  --hsm-config tpm.toml
```

Inline: `ctl keys-import` / `keys-export` (and REST
`POST /v1/zones/{apex}/keys/import|export`).

## Sealed KeyBundle (dual credentials)

Separate from [`SignerDump`](../operate/backup-restore.md) (which still stores
public key files as base64; private material is omitted unless
`--include-secrets` / `redact_secrets=false`). Use KeyBundle for
HSM-like transport of **software** private keys.

| Mode | Credentials to decrypt | Use |
|------|------------------------|-----|
| **A1** (`--mode a1`) | Two operator X25519 private keys | Dual-control ceremony |
| **B1** (`--mode b1`) | Destination X25519 + passphrase | Signer-to-signer move |

```bash
dwg-dnssec-signer keys gen-transport-key \
  --out-priv op-a.priv --out-pub op-a.pub
# … similarly op-b …

dwg-dnssec-signer keys backup --zone example.com. --mode a1 \
  --key-dir ./keys -o example.keys.bundle \
  --operator-a-pub op-a.pub --operator-b-pub op-b.pub

dwg-dnssec-signer keys restore --bundle example.keys.bundle --mode a1 \
  --backend files --key-dir ./other-signer/keys \
  --operator-a-priv op-a.priv --operator-b-priv op-b.priv
```

Mode B1: `--dest-pub` / `--dest-priv` plus `--passphrase`.

HSM-backed keys in a bundle export **public + Engine refs + timing only**;
vendor Backup-HSM remains out of band ([HSM keys](hsm.md)).
TPM-backed keys also carry the wrapped `.tpm` sidecar. Restore works only
on the originating TPM ([TPM keys](tpm.md); **Linux only; unsupported on
macOS**).

## Lab

The compose lab zones `keystore.`, `pkcs8.`, and `keystore-tpm.` exercise
the database backend, PKCS#8 sidecar, `ctl keys-backup` / `keys-restore`,
and TPM-sealed `kek_tpm` against swtpm. See
[Lab key store](../examples/inline-keystore-lab.md).

## Relation to SignerDump

- Prefer KeyBundle for private-key transport between hosts.
- Keep using `ctl backup` / `restore` for live state + optional key_dir snapshot;
  default dumps omit privates; pass `--include-secrets` only when restore
  must rewrite `key_dir`.
