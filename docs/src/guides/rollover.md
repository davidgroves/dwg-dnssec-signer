# Key and algorithm rollover

## Algorithm rollover (`method=algorithm`)

Use this to change the zone’s DNSSEC algorithm (not a same-algorithm ZSK/KSK
roll with a different `--algorithm`). Liberal RFC 6781 path: dual-sign the new
algorithm, then drive parent DS add/remove like a KSK/CSK roll:

`double_sign → cds_publish → wait_parent_ds → wait_rrsig_drain → cds_remove_old → wait_parent_ds_remove → retire_old → remove_old → done`

### Offline

```bash
dwg-dnssec-signer rollover start \
  --zone example.com. --key-dir keys/ \
  --method algorithm --algorithm 13

dwg-dnssec-signer sign … --key-dir keys/ --cds

# After ipublish (propagation + max(DNSKEY, data) TTL + safety):
dwg-dnssec-signer rollover advance --key-dir keys/ --resign-percent 100
dwg-dnssec-signer rollover ds --key-dir keys/
# Submit new DS at the parent, then:
dwg-dnssec-signer rollover ack --key-dir keys/ --kind parent_ds_seen
# Continue advance / ack through retire_old → remove_old → done.
```

With an active roll, `sign --cds` follows the roll phase. `--timing-ttl-data`
sets the longest authoritative data RR TTL used for publish/drain waits.

### Inline

```bash
dwg-dnssec-signer-inline ctl rollover-start example.com. \
  --method algorithm --algorithm 13

dwg-dnssec-signer-inline ctl rollover-watch --zone example.com.
```

After start, the daemon resigns, emits phase-aware CDS, and can auto-advance
timer/resign gates (`[zones.rollover]`). Parent DS still needs a human ack or
`dwg-dnssec-parent-agent`. Web UI Key roll view drives the same surfaces.

### Watching a roll in the Web UI

Open the control UI → **Key roll** → pick a zone. The page streams live phase
progress (same SSE as `ctl rollover-watch`). Leave Live on and watch the
timeline advance through CDS / parent DS / drain as the strategy gates allow.

<video controls width="100%" poster="../assets/ui-ksk-fastroll-poster.png">
  <source src="../assets/ui-ksk-fastroll.webm" type="video/webm">
  <source src="../assets/ui-ksk-fastroll.mp4" type="video/mp4">
</video>

Lab `child.veryfastroll.` KSK (`method=ksk_double_ds`, strategy `lab_fast`) with
Live progress; parent-agent auto-acks DS. Clip is a 2× speed-up of a real run
(~50s wall). Demo UI: `http://127.0.0.1:19180/` (`demo` / `demo`) — see
[Demo lab walkthrough](../tutorials/demo-lab.md).

## Go insecure (`method=go_insecure`)

Staged exit from DNSSEC (RFC 8078 §4 delete sentinel, RFC 6781 §4.4). No
successor key is minted; every active key is treated as "old". Phase path:
`planned → cds_publish → wait_parent_ds_remove → wait_rrsig_drain → remove_old → done`.

- Start publishes the CDS/CDNSKEY delete sentinel (`0 0 0 00`) immediately;
  it stops once the roll is `done` or `aborted`.
- `wait_parent_ds_remove` needs the parent to remove **all** DS records.
  With `[zones.parent_ds]` evidence, the parent DS set must be empty;
  `ctl rollover-ack parent_ds_remove_seen` is the manual equivalent.
- `dwg-dnssec-parent-agent --cds-poll` acts on the sentinel only when the
  signer reports `method=go_insecure`, sends one RFC 2136 delete-all for DS,
  confirms the DS set is empty, then acks. It refuses when
  `--cds-owned-tags` / owned SEP scope is set (multi-signer).
- `wait_rrsig_drain` soaks one drain interval after the parent DS is gone.
- `remove_old` strips local DNSSEC (RRSIG/NSEC/NSEC3/DNSKEY/CDS), switches the
  zone to durable `ingress.dnssec=unsign` serving, then deletes the old keys
  (point of no return). Restart keeps the zone unsigned via live-state.
- Not allowed as `method_zsk` / `method_ksk` in a strategy, and refused with
  `Engine: offline` KSKs.

```bash
dwg-dnssec-signer-inline ctl rollover-start example.org. --method go_insecure
```

## Strategies

Presets: `manual`, `supervised`, `automatic`, `lab_fast`. TOML is the
configured baseline; `ctl rollover-strategy-set` writes a durable override in
`state.redb`. See [Config layers](../configure/layers.md).

### Auto ZSK, manual KSK, spare minting

Intervals are independent of minting:

```toml
[zones.rollover]
strategy = "automatic"
zsk_interval_secs = 7776000
ksk_interval_secs = 0
mint_policy = "require_spare"   # or prefer_spare / always_mint
min_spare_zsk = 4
```

Scheduled starts honour `mint_policy` (same for manual `rollover-start` without
`--successor`). Pre-generate with `keygen --spare` / `ctl keys-mint --spare`.
See [HSM backup cadence](hsm.md#hsm-backup-cadence-spare--for-later-keys).

## Roll candidate (propose → AXFR → commit)

Under `publish_mode = periodic`, `ctl rollover-propose` builds a point-in-time
snapshot without writing key timings. Enable `[daemon].review_listen`, AXFR
the candidate for audit, then `rollover-commit` or `rollover-discard`.
Mutations invalidate the candidate. Cargo gate:
`cargo test --test inline_candidate -- --test-threads=1`; lab:
`demo/scripts/24-review-gate.sh`.

## Multi-signer (Model 2)

Peer ZSK/SEP imports, owned CDS removes, and the dual-signer lab automation are
documented in [Multi-signer (Model 2)](multi-signer.md).

## Evidence gates

- `[zones.parent_ds]` — content evidence + DS TTL soak before ack
- `[zones.dnskey_evidence]` — live DNSKEY observations for publish phases
  (default on)

Break-glass: `ctl rollover-advance … --jfdi '<reason>'`.

Same-algorithm ZSK/KSK/CSK methods use the same `rollover` / `ctl rollover-*`
machinery with a different `--method`.
