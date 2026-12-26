# TPM keys

**Linux only; unsupported on macOS** (including Apple Silicon tarballs and
Homebrew). `--features tpm` on macOS fails at build time.

Optional native TPM 2.0 backend for DNSSEC algorithms **8** (`RSASHA256`,
RSA-2048) and **13** (`ECDSAP256SHA256`). Other algorithms stay on disk,
PKCS#8, PKCS#11, or KMIP.

Build with `--features tpm` (needs `libtss2-dev` / `libtss2-esys`). This
feature is separate from umbrella `hsm`. Release tarballs, distro packages,
and the GHCR image are built **without** `tpm`.

Private BIND files set `Engine: tpm`. The public `.key` stays on disk. The
wrapped TPM blobs live in a `K*.tpm` sidecar (`Path:`). Those blobs are
unusable without the originating TPM.

```text
Engine: tpm
Server: local
Label: dwg-example.com-013-zsk-...
Path: Kexample.com.+013+12345.tpm
```

## Config

```toml
[[hsm.tpm]]
id = "local"
device = "/dev/tpmrm0"
# tcti = "swtpm:host=127.0.0.1,port=2321"
# pin_file = "secrets/tpm.pin"
```

Empty object auth is allowed so the inline daemon can sign unattended.
Optional `pin` / `pin_file` becomes the TPM object auth value.

Offline signing uses the same tables via `--hsm-config`.

The process needs access to the TPM device (`tss` group for `/dev/tpmrm0`).
Clearing or replacing the TPM destroys the keys. PCR-bound signing is not
supported: a kernel or firmware change would otherwise stop signing.

The signer loads each wrapped key once and keeps that TPM handle for later
signatures.

## Performance

TPM signing is **very slow** compared with software keys. The TPM serializes
every `TPM2_Sign`, and firmware TPMs typically produce only tens of ECDSA
P-256 signatures per second even after the key stays loaded.

On a Framework Laptop 13 (AMD Ryzen AI 7 350, Microsoft Pluton TPM), offline
algorithm 13 signing of 1,000 RRsets took 62.6 s in the NSEC sign phase
(**about 16 signatures/s**). The same host signed 100,000 software algorithm
13 RRsets in about 0.25 s. A 100,000-RRset TPM resign on that chip would
still take on the order of **two hours**. Other TPMs will differ, but a
large zone signed entirely from a TPM will not be performant enough.

Use a TPM key where the signature count stays small:

- a **KSK**, which signs the DNSKEY RRset (and CDS/CDNSKEY when published)
- a **very small** zone that changes infrequently

Do not put a large zone's ZSK or CSK on a TPM if signing latency matters.
Keep the bulk signer on software, PKCS#11, or KMIP, and use the TPM for the
few KSK signatures.

## Keygen / rollover

```bash
dwg-dnssec-signer keygen --zone example.com. --algorithm 13 --role zsk \
  --engine tpm --hsm-server local --hsm-config tpm.toml --out-dir ./keys

dwg-dnssec-signer-inline ctl keys-mint example.com. \
  --algorithm 8 --role zsk --engine tpm --hsm-server local
```

A rollover successor is minted on the same `Engine: tpm` / `Server=`.
`RemoveOld` deletes the wrapped sidecar when `[hsm].destroy_on_remove` is
true (default). Spare matching keys off `Engine` + `Server=`.

## Sealed key-store KEK

The TPM can also unlock software DNSSEC keys without signing every RRset.
Seal the `keys.redb` KEK (`[zones.keys] kek_tpm` or `--kek-tpm`). Signing
then uses the software algorithms and speed of the unlocked keys. A stolen
disk or backup cannot unseal that KEK. The running process still holds the
unlocked private keys in memory. PCR binding is not used, for the same
reason as TPM DNSSEC keys. Details: [Key store](key-store.md).

## Backup

`keys.redb` and sealed `KeyBundle` export carry the wrapped `.tpm` sidecar.
Restoring that bundle on another machine fails at load/sign time unless it
is the same TPM.

## Lab

The Linux demo lab zone `tpm.` uses **swtpm**, not the host firmware TPM.
See [`demo/config/hsm/README.md`](../../../demo/config/hsm/README.md).
