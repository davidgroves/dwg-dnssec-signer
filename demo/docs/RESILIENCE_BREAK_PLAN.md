# Plan: dual-signer resilience break demo

Book summary: [`docs/src/guides/multi-signer.md`](../../docs/src/guides/multi-signer.md)
(“Resilience demo”). This file is the **implementation design** for
`demo/scripts/32-dual-resilience.sh`.

---

## 1. What we are proving

RFC 8901 **Model 2** resilience is cryptographic **and** operational:

| Layer | Before break | After stopping peer A |
|-------|--------------|------------------------|
| Parent DS | Both SEPs | Unchanged (still both) |
| Apex DNSKEY on survivor | Local KSK+ZSK + peer ZSK(s) | Still holds peer A’s **public** ZSK; survivor still signs with its own ZSK |
| Nameserver set | `ns0.dual` + `ns1.dual` | Still published; one address times out |
| Auth answers | Either distribution | Only survivor distribution answers |

**Story for the room:** taking one provider offline does not invalidate the
other provider’s signatures, because every live apex already carries the peer’s
ZSK and the parent already trusts both SEPs. Resilience is “the other path still
validates,” not “the dead peer keeps answering.”

What we are **not** claiming:

- Instant seamless stub resolution with zero timeout (dual NS with one dead
  address still costs a retry).
- Automatic parent NS rewrite to drop the dead peer (optional v2).
- Safe continuous rolls **while** a peer is missing (owner sync cannot reach
  the dead control plane).

---

## 2. Lab topology (break targets)

```text
                    fake-root (parent DS + NS glue)
                         │
         ┌───────────────┴───────────────┐
         │                               │
  parent-agent-dual0              parent-agent-dual1
         │                               │
  dual-signer0 :53                dual-signer1 :53
  10.66.0.21                      10.66.0.22
  control :19104                  control :19105
         │                               │
  distribution-dual0              distribution-dual1
  10.66.0.33  (= ns0.dual)        10.66.0.34  (= ns1.dual)
  host :15363                     host :15364
```

Unsigned content still comes from `primary` → both signers. Parent glue in
`fake-root`:

| Name | Address | Role in break |
|------|---------|---------------|
| `ns0.dual.` | `10.66.0.33` | **Kill** (distribution-dual0; signer0 also stopped) |
| `ns1.dual.` | `10.66.0.34` | **Survivor** |

Default break side: **peer 0** (the one that also runs continuous `lab_fast`
ZSK/KSK). Survivor is peer 1 + `:15364`. Env override later:
`BREAK_PEER=0|1`.

`dual-driver` (`.73`) is **not** a nameserver; freeze it during the outage so
it does not spam failed ctl/dig against the dead peer or start an algorithm
roll that only one side can complete.

---

## 3. Threat / failure modes

### In scope for v1 script (happy resilience path)

**F1 — Hard stop of one signer + its distribution**

```bash
docker compose stop dual-driver
# wait idle…
docker compose stop dual-signer0 distribution-dual0
# optionally: docker compose stop parent-agent-dual0
```

Assertions: survivor answers + DNSSEC material still Model-2-shaped; dead
ports fail fast.

**F2 — Heal and re-converge**

Restart distribution then signer (order: distribution can come up empty until
signer is healthy; wait on healthchecks). Restart `dual-driver`. Assert both
distributions answer and peer-dnskey lists look consistent again.

### Explicitly out of scope for v1

| Mode | Why defer |
|------|-----------|
| Mid-roll break (ZSK/KSK/alg in `activate_new` / `ksk_double_ds`) | Needs freeze semantics + possibly JFDI; easy to strand CDS/DS |
| Break **both** peers | Trivial total outage; teaches nothing about Model 2 |
| Kill only the signer, leave a stale distribution answering forever | Confuses “stale slave” with “provider failure”; signatures may expire |
| Parent NS surgery mid-outage | Real ops playbook, but different demo (availability vs crypto) |
| Network partition (iptables) instead of compose stop | Nice chaos; more brittle in CI/lab laptops |
| Breaking `primary` | Upstream content failure, not multi-signer resilience |

### Recommended v2 / talk-track variants (document only until scripted)

1. **Stale NS timeout demo** — leave parent NS as dual; show dig `@fake-root`
   then query that sometimes hits dead `ns0` first; contrast with forced
   `@distribution-dual1`.
2. **Parent NS trim** — while peer0 is down, CSYNC or manual UPDATE leaves only
   `ns1.dual`; show recursive path no longer waits on dead address; on heal,
   restore dual NS via CSYNC again.
3. **Mid-ZSK-roll break** — freeze after dual0 has published a new ZSK that
   dual1 has **not** imported yet; show survivor still validates **old** data
   path; on heal, driver imports the missing ZSK (prove owner sync is the
   recovery mechanism).
4. **Signature-skew caution** — with short lab `expiration` (~45s) and
   `publish_interval` 10s, a long outage on one side is fine for the survivor;
   do not claim multi-hour offline slaves stay valid without refresh.

---

## 4. Why the crypto path survives (operator talking points)

Print these during the script’s **Explain** phase:

1. **Parent DS** (`dig @fake-root dual DS`) — ≥2 DS RRs covering both SEPs.
   Stopping peer0 does not remove peer0’s DS (owned-tag CDS poll only removes
   when that signer’s CDS says so — and that signer is down, so no hostile
   remove).
2. **Survivor DNSKEY** (`dig @distribution-dual1 dual DNSKEY`) — still ≥3
   keys: local KSK, local ZSK, **imported peer ZSK**. RRSIGs on `www.dual`
   are made by the **survivor’s** ZSK; validators need that ZSK in the apex
   they fetched from the survivor (they do).
3. **Peer SEP stays in CDS union** on the survivor — not required for answering
   `www.dual`, but shows Model 2 CDS still advertises both providers for the
   next parent poll from the live agent.
4. **What would break Model 2** — survivor apex **without** peer ZSK (forgot
   import); parent DS **missing** survivor SEP; algorithm mismatch (peer ZSK
   alg with no local published key of that alg). The break demo assumes
   `30-multi-signer-csync.sh` / `dual-driver` have already established a good
   baseline.

---

## 5. Client behaviour during the outage

| Client | Expected |
|--------|----------|
| `dig @127.0.0.1 -p 15363 …` | Timeout / connection fail |
| `dig @127.0.0.1 -p 15364 www.dual A +dnssec` | `192.0.2.90` + RRSIG |
| `dig @10.66.0.34 …` from `tools` | Same as survivor |
| `dig @fake-root dual NS` then follow NS | May try `10.66.0.33` first → delay, then `10.66.0.34` |
| Lab `validator` (`named.conf` dual forwarders `10.66.0.33; 10.66.0.34`) | Should eventually succeed via `.34`; may look flaky — **do not** make soft validator success a hard fail in v1 |
| UI `/dual0/` | Down / bad gateway |
| UI `/dual1/` | Up |

**Script rule:** hard assertions use **direct survivor address/port**. Soft
notes for recursive/validator path.

---

## 6. Parent-agent and automation during the outage

| Component | During break | Rationale |
|-----------|--------------|-----------|
| `dual-driver` | **Stopped** before break | Avoid alg-roll start / peer sync errors |
| `parent-agent-dual0` | Optional stop; default **leave running** | Parental DNS source: polls fail while dual-signer0 is down — noisy logs OK; must **not** delete the other provider’s DS |
| `parent-agent-dual1` | Keep running | Parental legacy AXFR + `--cds-owned-tags`; continues CDS/CSYNC for survivor; DS set should remain dual-SEP |
| dual-signer1 `lab_fast` | Intervals `0` (auto-advance only) | No new scheduled ZSK/KSK while peer0 is gone; still OK |
| dual-signer0 | Stopped | No rolls |

**Safety check in script after break:** parent DS count/tags still include
**both** pre-break SEPs (or at least survivor + previously known peer0 tag).
If peer0’s DS disappears, that is a product bug in owned-tag CDS scope — fail
the demo loudly.

---

## 7. Script design: `32-dual-resilience.sh`

### CLI / env

```bash
./demo/scripts/32-dual-resilience.sh           # full break + heal
./demo/scripts/32-dual-resilience.sh --break-only
./demo/scripts/32-dual-resilience.sh --heal-only
BREAK_PEER=1 ./demo/scripts/32-dual-resilience.sh   # optional later
```

Reuse `demo/scripts/lib.sh` (`compose`, `need_secret`, …). Not part of
`smoke.sh` / release gates (lab fiction, like algcycle).

### Phase A — Preconditions

1. Services up: both dual signers, both distributions, fake-root, tools.
2. Prefer: `./demo/scripts/30-multi-signer-csync.sh` already PASS once this
   boot (or re-run a slim subset: DNSKEY≥3, CDS≥2, parent NS ns0+ns1).
3. Snapshot to `/tmp/dual-resilience-$$/` (or `demo/tmp/` gitignored):
   - `peer-dnskey-list` JSON from both ctl endpoints
   - `dig` DNSKEY / CDS / DS / NS text
   - `www.dual` from both distributions
   - Active rollover status from both (`ctl rollover-status` or REST)

### Phase B — Arm (quiesce)

1. `docker compose stop dual-driver`
2. Wait until both peers report **idle** rolls (no `activate_new` /
   `ksk_double_ds` / algorithm in progress), timeout ~120s.
3. If dual0 still mid-roll: either wait, or fail with “re-run when idle /
   set strategy manual” — **do not** JFDI in v1.
4. Optional: set dual0 strategy `manual` via ctl for the duration (restore on
   heal) so a restarted dual0 does not immediately start a ZSK roll before
   sync.

### Phase C — Break

1. `docker compose stop dual-signer0 distribution-dual0`
2. Sleep 2–3s; confirm `:15361` / `:15363` do not answer SOA.
3. Banner:

   ```text
   BROKEN: dual-signer0 + distribution-dual0 (ns0.dual / 10.66.0.33)
   SURVIVOR: dual-signer1 + distribution-dual1 (ns1.dual / 10.66.0.34 / :15364)
   ```

### Phase D — Assert (hard)

| # | Check | Fail if |
|---|--------|---------|
| D1 | `dig +time=2 +tries=1 @127.0.0.1 -p 15363 dual SOA` | succeeds |
| D2 | `dig +dnssec @127.0.0.1 -p 15364 www.dual A` | no `192.0.2.90` or no RRSIG |
| D3 | Survivor DNSKEY line count | `< 3` |
| D4 | `dig @fake-root dual DS` | missing survivor SEP tag **or** missing broken peer’s pre-break SEP tag |
| D5 | Survivor control `peer-dnskey-list` | empty peers (lost imports) |

Soft (warn only): validator `www.dual`; recursive path via fake-root NS.

### Phase E — Explain (stdout narrative)

Cat the survivor DNSKEY, parent DS, and a one-paragraph Model 2 explanation
(see §4). Point at UI: `/dual1/` live, `/dual0/` dead.

### Phase F — Heal

1. `docker compose start distribution-dual0 dual-signer0` (or `up -d` those
   services). Wait `service_healthy`.
2. Confirm `:15363` SOA again; both `www.dual` answers.
3. `docker compose start dual-driver`
4. Wait up to ~90s for driver logs / peer lists to show mutual ZSK/SEP imports
   (compare key tags to Phase A snapshot; allow superseding tags if a roll
   completed on survivor — prefer “both providers represented” over exact tag
   equality).
5. Restore strategy if Phase B changed it.
6. Optional: re-run the DNSKEY/CDS assertions from script 30.

### Phase G — Report

Exit 0 + `PASS: dual resilience break/heal`. Print next steps (logs, UI,
re-enable continuous rolls).

### Failure handling

- Any hard assert → exit 1 with which phase failed and paths to snapshots.
- `--break-only` exits after Phase E (operator continues manually).
- `--heal-only` skips to Phase F (assumes services still stopped).

---

## 8. Observability hooks (nice-to-have in script)

- `docker compose logs --tail 30 dual-driver parent-agent-dual0 parent-agent-dual1`
  on failure.
- Note Grafana: dual metrics ports `:19102` / `:19103` — peer0 scrape dies;
  peer1 stays up (if dashboards include dual jobs).
- Wide events: survivor should still emit publish/refresh; absence on peer0 is
  expected.

---

## 9. Implementation checklist

When coding `32-dual-resilience.sh`:

- [x] Mirror style of `30-multi-signer-csync.sh` / `27-restart-and-backup.sh`
- [x] `lib.sh` + `need_secret` + compose helpers
- [x] Idle-roll wait helper (JSON parse like dual-driver / 31)
- [x] Direct-port dig helpers with short `+time` / `+tries`
- [x] Snapshot dir + Phase E narrative
- [x] `--break-only` / `--heal-only`
- [x] Link from `demo/README.md` script table
- [x] Expand book section to “run `32-…`” once script exists
- [ ] Manual dry-run on a warm lab (both break sides if `BREAK_PEER` supported)
- [ ] Confirm owned-tag CDS does **not** strip peer0 DS while peer0 is down

---

## 10. Acceptance criteria

**Must**

1. With peer0 + distribution-dual0 stopped, `:15364` returns signed `www.dual`.
2. Parent DS still shows both SEPs from the pre-break snapshot.
3. Survivor DNSKEY still includes a peer ZSK (≥3 DNSKEY RRs).
4. After heal, both distributions answer; `dual-driver` can run without
   sustained ctl errors for one sync loop.

**Should**

5. Script prints an explanation an operator can read aloud in a demo.
6. Dead side fails fast (short dig timeouts), not a multi-minute hang.

**Must not**

7. Run in CI / `release_gates.sh` / default `smoke.sh`.
8. Require rewriting parent NS for v1 PASS.
9. Leave `dual-driver` stopped after a full successful run.

---

## 11. Demo runbook (human, before the script exists)

```bash
# baseline
./demo/scripts/30-multi-signer-csync.sh

docker compose -f demo/docker-compose.yml stop dual-driver
# wait until both UIs show idle rolls…

docker compose -f demo/docker-compose.yml stop dual-signer0 distribution-dual0

dig @127.0.0.1 -p 15364 www.dual A +dnssec
dig @127.0.0.1 -p 15364 dual DNSKEY
docker compose -f demo/docker-compose.yml exec tools dig +norecurse @fake-root dual DS

# heal
docker compose -f demo/docker-compose.yml start distribution-dual0 dual-signer0
docker compose -f demo/docker-compose.yml start dual-driver
dig @127.0.0.1 -p 15363 www.dual A +dnssec
```

Talk track: §4 while pointing at `/dual1/` and parent DS.
