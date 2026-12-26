# Example: SoftHSM (PKCS#11)

Build with HSM support, provision a token, mint a key in the HSM, and sign.

## Build

```bash
cargo build --release --locked --features hsm-pkcs11
# or --features hsm
```

## SoftHSM token (operator-managed)

SoftHSM slot/token provisioning is **not** a product API. Create a token with
`softhsm2-util`, then point the signer at the module.

`hsm.toml`:

```toml
[[pkcs11]]
id = "softhsm"
module = "/usr/lib/softhsm/libsofthsm2.so"
# pin = "1234"
# pin_file = "secrets/softhsm.pin"
# slot = 0
```

Inline equivalent: `[[hsm.pkcs11]]` under `[hsm]` (see
`demo/config/signer/inline-hsm-pkcs11.toml`).

## Mint

```bash
dwg-dnssec-signer keygen \
  --zone example. --algorithm 13 --role csk \
  --engine pkcs11 --hsm-server softhsm --hsm-config hsm.toml \
  --out-dir keys/
```

The on-disk `.private` carries `Engine: pkcs11` / `Server: softhsm` / `Label: …`
instead of software key material.

## Offline sign

```bash
dwg-dnssec-signer sign \
  --zone example. \
  --input zones/example.zone \
  --output zones/example.signed \
  --key-dir keys/ \
  --hsm-config hsm.toml \
  --denial nsec3optout \
  --memory-limit 8G
```

## Inline

```toml
[hsm]
[[hsm.pkcs11]]
id = "softhsm"
module = "/usr/lib/softhsm/libsofthsm2.so"
pin_file = "secrets/softhsm.pin"
```

```bash
dwg-dnssec-signer-inline ctl keys-mint example. \
  --algorithm 13 --role zsk --engine pkcs11 --hsm-server softhsm --spare
```

Spare / Luna backup cadence: [HSM keys](../guides/hsm.md). Lab scripts:
`demo/scripts/11-hsm-softhsm.sh`, `11-hsm-pkcs11.sh`, `12-hsm-kmip.sh`.
TPM lab zone `tpm.` is `13-tpm.sh` (**Linux only; unsupported on macOS**).
