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
peer_nameservers = ["ns1.example."]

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
| Import public ZSK/SEP | `peer-dnskey-add --presentation …` | `POST …/peer-dnskeys` |
| Drop API-managed peer | `peer-dnskey-remove --key-tag N` | `DELETE …/peer-dnskeys/{tag}` |
| Apex CSYNC | `csync-set` / `csync-clear` | `PUT/DELETE …/csync` |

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

See also `demo/scripts/32-dual-disjoint-alg-sketch.sh`.

## Key rolls

| Roll | Local peer | Other peer | Parent |
|------|------------|------------|--------|
| ZSK | `zsk_pre_publication` | Import new public ZSK; drop retired | No DS change |
| KSK | `ksk_double_ds` + CDS | Import new SEP into peer CDS union | CDS-poll adds; removes only **owned** SEP tags |
| Algorithm | Same-alg roll: coordinated start on all peers. Disjoint UNIVERSAL peers may run under `multi-alg-rules` without forcing the peer to dual-sign | Cross-import public keys; each side keeps its own signing algorithm | DS follows algorithm/KSK path; UNIVERSAL path must remain valid |

`dwg-dnssec-parent-agent --cds-owned-tags …` bootstraps ownership; each CDS poll
**refreshes** tags from `GET …/peer-dnskeys` → `owned_sep_key_tags` so continuous
KSK rolls stay correct. Adds still follow the full (union) CDS.

## Demo lab (`dual.`)

Compose peers `dual-signer0` / `dual-signer1`, distributions, and
`parent-agent-dual0` / `dual1` (CDS + CSYNC). UI:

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
