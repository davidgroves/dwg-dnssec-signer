# HSM keys

Optional. Build with `--features hsm` (or `hsm-pkcs11` / `hsm-kmip`).
SoftHSM walkthrough: [SoftHSM keys example](../examples/hsm-softhsm.md).
Native TPM keys (algorithms 8 and 13, **Linux only; unsupported on macOS**):
[TPM keys](tpm.md).

Private BIND files may set `Engine: pkcs11` or `Engine: kmip` instead of
software key material; the public `.key` (and timing fields) stay on disk.

```text
Engine: pkcs11
Server: softhsm
Label: hsm.example-csk
```

```text
Engine: kmip
Server: cosmian
PrivateId: <kmip-unique-id>
```

Inline TOML: `[hsm]` / `[[hsm.pkcs11]]` / `[[hsm.kmip]]`. Offline signing:
`--hsm-config path.toml`.

**Keygen / rollover:** `keygen --engine pkcs11|kmip --hsm-server <id>
--hsm-config …` mints inside the token. Starting a rollover without
`--successor` on an HSM-backed active key calls CreateKeyPair on the same
`Server=` unless a spare is claimed under `mint_policy` (see below).

**PKCS#8 file keys** (not HSM): `keygen --key-format pkcs8` writes
`Engine: pkcs8` / `Path: ….pem` plus an unencrypted PKCS#8 PEM sidecar.

## HSM backup cadence (spare / for-later keys)

Some operators must back up every private key object in the HSM (for example
Luna Backup-HSM sync). Daily CreateKeyPair during automatic ZSK rolls forces
frequent backups. The signer supports Knot-style **spare** keys so you can
batch-mint once, back up once, then let rolls **claim** pre-generated keys.

### Recommended policy

```toml
[zones.rollover]
strategy = "automatic"
zsk_interval_secs = 7776000   # e.g. 90d
ksk_interval_secs = 0         # manual KSK only
mint_policy = "require_spare" # never CreateKeyPair on schedule
min_spare_zsk = 4             # Prometheus under-stock gauge
min_spare_ksk = 2
```

Batch-mint spares into the zone `key_dir` (disk or HSM), then run your HSM
backup once:

```bash
# Offline (repeat for ~2 years of ZSK runway)
dwg-dnssec-signer keygen --zone example.com. --algorithm 13 --role zsk \
  --engine pkcs11 --hsm-server luna --hsm-config hsm.toml \
  --out-dir /var/lib/signer/example/keys --spare

# Inline
dwg-dnssec-signer-inline ctl keys-mint example.com. \
  --algorithm 13 --role zsk --engine pkcs11 --hsm-server luna --spare
```

Spare keys write `Spare: yes` and omit Publish/Activate. They are loaded for
inventory but **never** published or used for signing until a rollover claims
them (FIFO by `Created:`, then key tag / path). Claiming clears `Spare:` and
applies the roll’s Publish/Activate timings.

`mint_policy` values:

| Policy | Behaviour when `--successor` is omitted |
|--------|-----------------------------------------|
| `always_mint` (default) | CreateKeyPair / disk mint (historical behaviour) |
| `prefer_spare` | Claim oldest matching spare; mint only if none remain |
| `require_spare` | Fail the start if no matching spare (best for Luna cadence) |

Matching uses role (SEP), algorithm, and storage affinity (same `Engine` /
`Server=` as the active peer when HSM-backed).

Manual KSK: `ctl rollover-start … --method ksk_double_ds` with
`mint_policy = require_spare` claims a KSK spare, or pass `--successor` to an
explicit base. Parent DS still needs ack / parent-agent.

Observability:

- Key status includes `spares: { zsk, ksk, under_stocked }` and key `state: spare`
- Prometheus: `inline_dnssec_spare_keys{zone,role}`, `inline_dnssec_spare_under_stocked{zone}`
- Hooks: `key.generated` (mint), `key.claimed_spare` (claim)

HSM object backup / Backup-HSM sync remains **out of band** — the signer does
not drive vendor backup tools.

## Lab vs release image

The **demo lab** image builds with HSM and TPM features and SoftHSM/Cosmian/swtpm wiring
(`demo/config/hsm/README.md`, scripts `11-hsm-pkcs11.sh` / `12-hsm-kmip.sh` / `13-tpm.sh`).
The **GHCR release** distroless image is not built with HSM or TPM features — use a
native/feature build or a custom image when you need PKCS#11/KMIP/TPM.
TPM is **Linux only; unsupported on macOS**.
