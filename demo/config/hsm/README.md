# Lab HSM backends

Two demo zones name the **wire protocol** they use:

| Zone | Protocol | Backend | Provision |
|------|----------|---------|-----------|
| `pkcs11` | **PKCS#11** | SoftHSM in the signer | `11-hsm-pkcs11.sh` |
| `kmip` | **KMIP** | Cosmian/Eviden KMS (`kms` service) | `12-hsm-kmip.sh` |

File-backed Ed25519 CSKs remain on `demo` and the catalog/member zones.

## PKCS#11 (SoftHSM in the signer)

1. Host: `./demo/scripts/00-bootstrap.sh` (calls `11-hsm-pkcs11.sh`) or run
   that script alone.
   - Inits SoftHSM token `dwg-demo` under `demo/hsm/tokens/`
   - Writes container conf `demo/hsm/softhsm2.conf` (`tokendir = /hsm/tokens`)
   - Provisions alg-13 CSK → `demo/keys/pkcs11/` (`Engine: pkcs11`)
2. Compose mounts `./hsm` → `/hsm`, sets `SOFTHSM2_CONF`, and
   `[[hsm.pkcs11]]` lives in [`../signer/inline.toml`](../signer/inline.toml).
3. Lab signer image builds with `FEATURES=hsm` and installs `softhsm2`.

```bash
dig -y hmac-sha512:xfer.lab.:$(cat demo/secrets/xfer.b64) @signer pkcs11 SOA
```

### SoftHSM CSK rollover

```bash
ctl rollover-start pkcs11. --method csk
```

On `RemoveOld`, the daemon destroys old PKCS#11 objects when
`[hsm].destroy_on_remove` is true (default). Cross-backend rolls (file↔HSM)
need a pre-provisioned `--successor`.

## KMIP (Cosmian / Eviden KMS)

Cosmian’s KMIP **socket** requires TLS **and** client-certificate auth. The
provision script signs server/client PEMs with the shared lab CA in
`demo/tls/`, copies that CA to `demo/hsm/kmip/ca.crt`, rewrites
`cosmian.toml`, starts `kms`, and runs `keygen --engine kmip`.

1. `./demo/scripts/12-hsm-kmip.sh` (also from bootstrap)
2. Compose: `kms` on `10.66.0.80`, HTTP `:19998`, KMIP `:15696` → `5696`
3. Signer `[[hsm.kmip]]` points at `kms:5696` with mTLS paths under `/hsm/kmip/`

```bash
dig -y hmac-sha512:xfer.lab.:$(cat demo/secrets/xfer.b64) @signer kmip AXFR
ctl rollover-start kmip. --method csk
```

Host-side keygen uses `demo/hsm/kmip-host.toml` (`127.0.0.1:15696`).

### Optional: cascade-hsm-bridge (not vendored)

Operators with PKCS#11-only appliances can run upstream `cascade-hsm-bridge` as
a KMIP front-end and point `[[hsm.kmip]]` at it the same way as Cosmian.
