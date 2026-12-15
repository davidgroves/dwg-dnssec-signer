# Lab HSM backends

## Direct PKCS#11 (SoftHSM in the signer)

1. Host: `./demo/scripts/11-hsm-softhsm.sh` (init token + provision alg-13 key for `example.com`).
2. Build the signer image with HSM features (see `demo/Dockerfile.signer` `FEATURES=hsm`).
3. Mount `demo/hsm` into the signer, set `SOFTHSM2_CONF`, and add `[hsm]` / `[[hsm.pkcs11]]` from [`../signer/inline-hsm-pkcs11.toml`](../signer/inline-hsm-pkcs11.toml) into `inline.toml`.
4. Remove any leftover Ed25519 `Kexample.com.+015+*` pairs so the zone uses the HSM CSK only; re-run bootstrap DS/trust-anchor for alg 13.

### SoftHSM CSK rollover

Once the HSM CSK is live and the inline signer has `[hsm]` configured:

```bash
# Automatic: CreateKeyPair on the same SoftHSM server, write Engine .key/.private
# (inside the signer container, same ctl wrapper as 08-parent-ksk-roll.sh)
ctl rollover-start example.com. --method csk

# Or pre-provision a successor, then:
#   cargo run --features hsm -- keygen … --engine pkcs11 --hsm-server softhsm --hsm-config demo/hsm/hsm.toml
#   ctl rollover-start example.com. --method csk --successor /path/to/Knew…
```

Advance and parent-DS ack the same as a file-backed CSK roll (`08-parent-ksk-roll.sh`). On `RemoveOld`, the daemon destroys the old PKCS#11 objects when `[hsm].destroy_on_remove` is true (default).

Cross-backend rolls (file↔HSM) require a pre-provisioned `--successor`; automatic mint stays on the same Engine/Server.

## KMIP via Eviden / Cosmian KMS

```bash
cd demo && docker compose --profile hsm up -d kms
```

Default Cosmian image exposes HTTP on `:9998`. **KMIP wire protocol** needs a server config with `socket_server_start` + TLS (see Cosmian docs). Point the signer at:

```toml
[[hsm.kmip]]
id = "cosmian"
endpoint = "kms:5696"
insecure = true   # lab only
```

and use `Engine: kmip` / `Server: cosmian` / `PrivateId: …` in the BIND `.private` file.

### KMIP CreateKeyPair (Cosmian)

With a working KMIP endpoint and `[[hsm.kmip]]` registered:

```bash
cargo run --features hsm -- keygen \
  --zone example.com. --algorithm 13 --role csk \
  --engine kmip --hsm-server cosmian --hsm-config path/to/hsm.toml \
  --outdir keys/example.com
```

Rollovers that start from an `Engine: kmip` active key call CreateKeyPair + Activate on that same `Server=` automatically (same as SoftHSM PKCS#11). Pre-provisioned successors via `--successor` are also supported.

## Optional: cascade-hsm-bridge (not vendored)

Operators with PKCS#11-only appliances can run the **upstream** `cascade-hsm-bridge` package/image as a KMIP front-end. This repo does not vendor that source; configure `[[hsm.kmip]]` to its listen address the same way as Cosmian.
