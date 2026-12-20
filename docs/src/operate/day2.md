# Reload, shutdown, recovery

Inline daemon day-2 operations.

## Soft reload

With `--config`, re-read TOML via:

- `ctl reload`
- `POST /v1/reload`
- Unix **SIGHUP**

Parse/load failure leaves the running state unchanged. Soft reload never
rebinds listen/control/metrics sockets. Classification of settings:
[Soft reload](../configure/soft-reload.md).

## Stalled outbound transfers

A secondary that stops reading can leave an AXFR/IXFR live until
`tcp_idle_secs` or the peer disconnects. List sessions with `ctl transfers`,
then abort a live outbound send with `ctl transfer-cancel <ID>` or
**Cancel** on the Transfers page. With `[daemon].single_outgoing_xfr = true`,
that abort is what frees the zone for the next distribution pull. Changing
`single_outgoing_xfr` requires a daemon restart.

## Clean shutdown

Preferred: `SIGTERM` / `SIGINT`, or `ctl shutdown` / `POST /v1/shutdown`.

Sequence:

1. Stop accepting new TCP/UDP DNS connections (and wake refresh threads).
2. Drain in-flight TCP handlers (budget ≈ `max(2 × tcp_idle, 60s)`).
3. Force-publish every dirty **periodic** zone (best-effort NOTIFY after unlock).
4. Persist the secondary-visible IXFR journal to redb.
5. Emit `daemon.shutdown_complete` and exit.

`ctl shutdown --wait` blocks until step 5 (or `--timeout-secs`). Without
`--wait`, the API returns after step 1 while drain continues.

## Unclean shutdown

Kill -9, OOM, or power loss:

| Store / mode | What survives | What is lost | Recovery on restart |
|--------------|---------------|--------------|---------------------|
| **redb** working tables | Last **committed** write txn | In-flight staging | Reopen `zone.redb` |
| **redb** published | Last successful periodic publish | Unpublished dirty window | Working SOA may lead published; loader marks dirty |
| **IXFR journal** (redb) | Last `save_journal` | Unsaved journal window | Secondaries may need AXFR if gap |
| **MemoryStore** | Nothing | Entire zone | Re-bootstrap from zonefile/upstream |
| **state.redb** | Committed rows (gates, roll, strategy, API keys, catalog member claims, API-created tenant groups) | Uncommitted mint | Reopen; migrate legacy `control.redb` once |

Do **not** rely on MemoryStore for anything you cannot rebuild. Prefer redb
(`data_dir` / `paths.data_root`). Clean shutdown minimizes “working ahead of
published” windows and journal gaps.

## Useful ctl commands

```bash
export DWG_CONTROL_TOKEN=…
dwg-dnssec-signer-inline ctl status
dwg-dnssec-signer-inline ctl zones
dwg-dnssec-signer-inline ctl reload
dwg-dnssec-signer-inline ctl log-level debug
dwg-dnssec-signer-inline ctl shutdown --wait
```
