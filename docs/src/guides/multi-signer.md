# Multi-signer DNSSEC (Model 2)

RFC 8901 **Model 2**: each provider has its own KSK and ZSK. Every provider
publishes the **other providers’ public ZSKs** in apex DNSKEY (so validators can
authenticate responses from any peer), and parent DS covers **each** provider’s
SEP. Providers do **not** need a direct link to each other — the zone owner (or
an automation helper) imports public keys and drives parent DS.

This product surface is **experimental**.

**Hands-on setup** (two loopback providers, peer import, CSYNC, parent DS,
offline `--extra-dnskey`): [Multi-signer example](../examples/multi-signer.md).

## Inline configuration

```toml
[zones.multi_signer]
enabled = true
cds_poll_scope = "owned"          # parent CDS removes only this signer’s SEPs
# Legacy shorthand — metadata only unless ns_merge / local_ns / peer_ns is set:
peer_nameservers = ["ns1.example."]

# NS merge (experimental): daemon owns apex NS (+ in-bailiwick glue) as the
# union of local ∪ peer entries with per-provider ownership. Leave drops by
# provider label. peer_nameservers alone does *not* enable merge.
# ns_merge = true
# [[zones.multi_signer.local_ns]]
# name = "ns0.example."
# a = ["192.0.2.1"]
# [[zones.multi_signer.peer_ns]]
# name = "ns1.example."
# provider = "other-signer"
# a = ["192.0.2.2"]

# Optional TOML seed (immutable origin). Prefer API/ctl imports so retired
# peer keys can be removed during rolls.
# [[zones.multi_signer.peer_dnskeys]]
# path = "/keys/peers/peer-zsk.key"
# provider = "other-signer"
```

Control / ctl:

| Action | ctl | REST |
|--------|-----|------|
| List peers + owned SEP tags | `peer-dnskey-list` | `GET …/peer-dnskeys` |
| Import public ZSK/SEP | `peer-dnskey-add --presentation … [--publish-cds true\|false]` | `POST …/peer-dnskeys` (`publish_cds`, default true) |
| Drop API-managed peer | `peer-dnskey-remove --key-tag N` | `DELETE …/peer-dnskeys/{tag}` |
| Apex CSYNC | `csync-set` / `csync-clear` | `PUT/DELETE …/csync` |
| NS merge status / recipe | `ms-status` | `GET …/multi-signer` |
| Add/update owned NS | `ms-ns-add --name … --provider …` | `POST …/multi-signer/ns` |
| Drop API-managed NS | `ms-ns-remove --name …` | `DELETE …/multi-signer/ns/{name}` |
| Start join recipe | `ms-join --provider … --ns …` | `POST …/multi-signer/join` |
| Advance join/leave (override) | `ms-advance [--ack keys\|ds\|parent_ns]` | `POST …/multi-signer/join/advance` |
| Start leave recipe | `ms-leave --provider …` | `POST …/multi-signer/leave` |
| Abort recipe | `ms-abort` | `DELETE …/multi-signer/recipe` |

### Join / leave (decentralized automation)

Each signer runs draft-ietf-dnsop-dnssec-automation §5.3 / §5.4 itself.
The daemon observes parent DS and NS (`[zones.parent_ds]`), polls the
joining nameservers for DNSKEY/CDS/NS, and advances when the observed
state matches. Wait times follow the draft: DS-Wait-Time is the parent
DS TTL, DNSKEY-Wait-Time is DNSKEY TTL plus rollover
`propagation_delay`, and join waits the maximum of those two after the
parent publishes DS. Leave waits NS-Wait-Time plus RRSIG-Wait-Time
before dropping the leaving provider’s API peer keys, then waits for
parent DS to drop those SEP tags.

`[zones.multi_signer] step_timeout` (default 86400 seconds, `0` disables)
caps each parent/peer wait. When it expires the recipe sets `stalled`
and stops; `ctl ms-status` shows `last_error`. Manual
`ms-advance --ack keys|ds|parent_ns` remains an override, including to
unstall. Recipe state lives in the `.dwg-ms-recipe.json` sidecar so a
restart resumes.

**Join:** observe/import peer DNSKEY/SEP → wait parent DS → wait
max(DS, DNSKEY) → merge NS → publish CSYNC → wait parent NS  
**Leave:** drop provider NS → publish CSYNC → wait parent NS → wait
NS/RRSIG → drop peer keys → wait parent DS

The recipe publishes CSYNC with the NS bit, and with A and AAAA when any
nameserver is in bailiwick, so the parent replaces glue as well as the NS set.
`ctl csync-set --types NS,A,AAAA` does the same by hand.

`ns_merge` turns on when you set `ns_merge = true`, configure structured
`local_ns` / `peer_ns`, or start `ms-join`. Legacy `peer_nameservers` alone
stays forward-compat metadata. While merge is on, client **UPDATE** of apex NS
(and managed in-bailiwick A/AAAA glue) is ignored, and upstream **AXFR/IXFR**
cannot permanently clobber the ownership union (strip + re-sync). Lab
walkthrough: `demo/scripts/34-multi-signer-join-leave.sh`.

Offline: `--extra-dnskey` / `--dnskey keep` for Model 2-shaped zonefiles.

**Algorithms:** default (`signing.multi_alg_policy = "all"`) requires peer
DNSKEYs to share an algorithm with a published local key. For disjoint
UNIVERSAL algorithms (e.g. local 13, peer 8), set
`signing.multi_alg_policy = "multi-alg-rules"` (offline:
`--multi-alg-policy multi-alg-rules`). That is the draft-ietf-dnsop-multi-alg-rules
gate: selective RRSIGs plus Model 2 public-key union. Each side still signs only
with its own private keys. Keytags must not collide locally.

```toml
[zones.signing]
multi_alg_policy = "multi-alg-rules"
```

See also `demo/scripts/32-dual-disjoint-alg-sketch.sh` (compose lab: mint a disjoint peer ZSK and `peer-dnskey-add` it on `dual-signer0/1`).

## Key rolls

| Roll | Local peer | Other peer | Parent |
|------|------------|------------|--------|
| ZSK | `zsk_pre_publication` | Import new public ZSK; drop retired | No DS change |
| KSK | `ksk_double_ds` + CDS | Import new SEP into peer CDS union. Re-import with `--publish-cds false` after the peer withdraws CDS and the SEP DNSKEY is still published | CDS-poll adds; removes only **owned** SEP tags |
| Algorithm | Same-alg roll: coordinated start on all peers. Disjoint UNIVERSAL peers may run under `multi-alg-rules` without forcing the peer to dual-sign | Cross-import public keys; each side keeps its own signing algorithm | DS follows algorithm/KSK path; UNIVERSAL path must remain valid |

A parental agent with the default `--child-source dns` needs no ownership
hints: it acts only when every provider's nameserver serves the same validated
CDS union, so one provider cannot remove another's DS. The legacy
`--child-source axfr` path reads a single provider and needs
`--cds-owned-tags …`; each poll **refreshes** tags from `GET …/peer-dnskeys` →
`owned_sep_key_tags` so continuous KSK rolls stay correct. Adds still follow
the full (union) CDS.

## Demo lab (`dual.`)

Compose peers `dual-signer0` / `dual-signer1`, distributions, and
`parent-agent-dual0` (parental, DNS source) / `dual1` (parental, legacy
AXFR source). Signers use `[zones.parent_ds] auto_ack` instead of hooks. UI:

- http://127.0.0.1:19180/dual0/
- http://127.0.0.1:19180/dual1/

(basic auth `demo` / `demo`)

| Automation | Role |
|------------|------|
| `dual-signer0` `[zones.rollover] strategy=lab_fast` | Continuous ZSK (~4m) + KSK (~12m) |
| `dual-signer1` lab_fast with intervals `0` | Auto-advance only (no scheduled ZSK/KSK) |
| `dual-driver` | Continuous owner-mediated peer sync + **coordinated** algorithm rolls (`15→13→14` by default) |

Watch / one-shot checks:

```bash
./demo/scripts/30-multi-signer-csync.sh   # union DNSKEY/CDS + CSYNC parental NS
./demo/scripts/34-multi-signer-join-leave.sh  # automated NS merge join/leave
./demo/scripts/31-dual-fastroll-watch.sh  # host-side watch + sync (optional if dual-driver is up)
docker compose -f demo/docker-compose.yml logs -f dual-driver
```

Pause automation: `docker compose stop dual-driver` (and/or set strategy
`manual` on dual-signer0).

Standards pointers: [STANDARDS.md](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/STANDARDS.md)
(RFC 8901 / 7477 / 8078). Lab architecture: [DEMO_LAB.md](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/DEMO_LAB.md).

## Resilience demo (`32-dual-resilience.sh`)

Run after a healthy Model 2 baseline (`30-multi-signer-csync.sh`):

```bash
./demo/scripts/32-dual-resilience.sh           # break + heal
./demo/scripts/32-dual-resilience.sh --break-only
./demo/scripts/32-dual-resilience.sh --heal-only
```

Full design (phases, assertions, failure modes, talk track):
[`demo/docs/RESILIENCE_BREAK_PLAN.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/demo/docs/RESILIENCE_BREAK_PLAN.md).

**Goal.** Stop `dual-signer0` + `distribution-dual0` (`ns0.dual` /
`10.66.0.33` / host `:15363`). Clients that reach the survivor
(`distribution-dual1` / `ns1.dual` / `:15364`) still resolve signed `www.dual`.
Heal and let `dual-driver` re-converge.

**Why this works (Model 2).** The survivor’s apex DNSKEY already carries the
dead peer’s **public** ZSK; parent DS already lists **both** SEPs. Taking one
provider offline removes one NS address, not the cryptographic path for the
other. Owned-tag CDS must **not** strip the down peer’s DS while it is silent.

Hard checks use **direct survivor address/port** (recursive/validator paths are
soft). Not part of `smoke.sh` / release gates.

**Out of scope for v1:** parent NS trim mid-outage, mid-roll chaos, breaking
both peers, CI/smoke gating. See the plan doc for v2 variants (stale-NS
timeout demo, mid-ZSK-roll break).
