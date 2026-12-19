# Verisign MTL Mode interop images

Pinned sources for independent algorithm 19 verification and the demo
SigTag lab. Drafts: `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07` and
`draft-hdong-dnsop-ml-dsa-mtl-dnssec-sigtag-ext-02`.

| Image | Source | Pin |
|-------|--------|-----|
| `pqc_mtl_mode:latest` | [verisign/MTL](https://github.com/verisign/MTL) tag `MTLLIB_1_3_3` | commit `50ad05300c9969a9fc968448eed1971c642bb39f` |
| `pqc_ldns:latest` | [verisign/mtl-mode-ldns](https://github.com/verisign/mtl-mode-ldns) | commit `dab78dd7286e2922ed1ad0fb5141bc5f637438bb` |
| `mtl-nsd:latest` | [verisign/mtl-mode-nsd](https://github.com/verisign/mtl-mode-nsd) | commit `a1b7e6262d8e4cfd6062aa5919e9c34b12ddc427` |
| `mtl-unbound:latest` | [verisign/mtl-mode-unbound](https://github.com/verisign/mtl-mode-unbound) | commit `c2ba24792aaa93c0f090873a0c856fa4f4666c9f` |

ldns, NSD, and Unbound images `FROM pqc_mtl_mode:latest`. MTL 1.3.3 already
implements draft cSHAKE128 (`MTLLEAF` / `MTLINT`); the older local
`mtl_hash_cshake.patch` is no longer needed.

```bash
./scripts/interop/verisign/build_images.sh
```

`tests/mtl_interop.rs` uses `pqc_ldns:latest` unless `DWG_PQC_LDNS_IMAGE` is set.
The demo lab starts NSD and Unbound with `docker compose --profile mtl`.
