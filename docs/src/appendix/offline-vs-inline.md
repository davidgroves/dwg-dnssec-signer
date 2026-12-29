# Offline vs inline

| | Offline `dwg-dnssec-signer` | Inline `dwg-dnssec-signer-inline` |
|--|----------------------------|----------------------------------|
| Job | From-scratch sign of a text master under RSS limit | Incremental serve + sign of deltas |
| Scale target | TLD / very large zones | Small–medium continuous zones |
| Store | Spill/sort scratch under `--tmpdir` | MemoryStore or redb (`data_dir`) |
| ZONEMD | At sign time | Periodic publish (SIMPLE) or MERKLE3 |
| Control plane | CLI only | REST + `ctl` + Web UI |
| Status | Experimental | Experimental |

Inline does **not** replace offline for bulk TLD resigns. Offline does not
speak AXFR/IXFR or host a control UI.

Zone files that move between the two binaries are RFC 1035 presentation
today: offline `sign` writes expanded signed text, and inline bootstrap
reads a zonefile (then strips DNSSEC and re-signs with local keys, or
serves unsigned). Format names, the proposed `dwgz` binary snapshot, and
the offline-to-inline import modes (default re-sign, opt-in passthrough)
are in [Zone text and binary formats](../reference/zone-formats.md).
