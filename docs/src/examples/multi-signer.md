# Example: multi-signer Model 2 setup

Two providers each keep their own KSK and ZSK. Each publishes the **other’s
public ZSK** (and usually the peer SEP in CDS). Parent DS covers **both** SEPs.
Providers do not need a direct signer↔signer link — the zone owner (or a small
sync helper) imports public keys.

Policy background: [Multi-signer guide](../guides/multi-signer.md). This page is
a loopback lab you can run without the full compose stack.

## What you will build

| Host | DNS | Control | Role |
|------|-----|---------|------|
| Provider A | `127.0.0.1:5353` | `:9101` | Owns `ns0.example.` |
| Provider B | `127.0.0.1:5354` | `:9102` | Owns `ns1.example.` |

Both serve the same apex `example.` from a static unsigned zone (no upstream).
After peer import, each apex DNSKEY has local KSK + local ZSK + peer ZSK.

## 1. Directories and tokens

```bash
ROOT=$PWD/ms-lab
mkdir -p "$ROOT"/{a,b}/{secrets,data,keys/example.,zones,peers}
umask 077
openssl rand -hex 32 | tee "$ROOT/a/secrets/control.token" > "$ROOT/b/secrets/control.token"
```

## 2. Unsigned zone (identical on both)

```bash
cat > "$ROOT/a/zones/example.zone" <<'EOF'
example.  3600  IN SOA ns0.example. hostmaster.example. (
                        1 3600 600 86400 3600 )
example.  3600  IN NS  ns0.example.
example.  3600  IN NS  ns1.example.
ns0.example. 3600 IN A 127.0.0.1
ns1.example. 3600 IN A 127.0.0.1
www.example. 300  IN A 192.0.2.80
EOF
cp "$ROOT/a/zones/example.zone" "$ROOT/b/zones/example.zone"
```

## 3. Keys — each provider generates its own KSK + ZSK

```bash
dwg-dnssec-signer keygen --zone example. --algorithm 13 --role ksk \
  --out-dir "$ROOT/a/keys/example."
dwg-dnssec-signer keygen --zone example. --algorithm 13 --role zsk \
  --out-dir "$ROOT/a/keys/example."

dwg-dnssec-signer keygen --zone example. --algorithm 13 --role ksk \
  --out-dir "$ROOT/b/keys/example."
dwg-dnssec-signer keygen --zone example. --algorithm 13 --role zsk \
  --out-dir "$ROOT/b/keys/example."
```

Export **public** `.key` files for the peer (never the peer’s `.private`):

```bash
# A’s ZSK + KSK publics → B’s peers/  (and the reverse)
cp "$ROOT/a/keys/example."/Kexample.+013+*.key "$ROOT/b/peers/"
cp "$ROOT/b/keys/example."/Kexample.+013+*.key "$ROOT/a/peers/"
# Optionally keep only the ZSK (flags 256) for DNSKEY and the KSK (257) for CDS —
# peer-dnskey-add accepts either; SEP presentation feeds CDS/CDNSKEY
# unless --publish-cds false (SEP stays in DNSKEY, CDS/CDNSKEY omitted).
```

## 4. Config — provider A

`$ROOT/a/inline.toml`:

```toml
version = 1

[daemon]
listen = "127.0.0.1:5353"
control_listen = "127.0.0.1:9101"
control_token_file = "secrets/control.token"
metrics_listen = "127.0.0.1:9100"
log_level = "info"
log_format = "json"

[paths]
data_root = "data"
keys_root = "keys"
zones_root = "zones"

[[zones]]
apex = "example."
key_dir = "keys/example."
input = "zones/example.zone"

[zones.denial]
mode = "nsec3optout"

[zones.signing]
publish_mode = "periodic"
publish_interval = "15s"
zonemd = "sha384"
# Same algorithm on both peers → "all" is fine.
# Disjoint UNIVERSAL algorithms (e.g. A=13, B=8): use "multi-alg-rules".
multi_alg_policy = "all"
journal = 64
inception = "now-1h"
expiration = "now+14d"
refresh = "7d"

[zones.acl]
allow_transfer = ["127.0.0.0/8"]

[zones.multi_signer]
enabled = true
cds_poll_scope = "owned"                 # parent CDS removes only our SEPs
peer_nameservers = ["ns1.example."]      # the other provider’s NS
# Prefer ctl/API imports (removable on rolls). TOML peer_dnskeys are immutable.
```

## 5. Config — provider B

Copy A’s file to `$ROOT/b/inline.toml` and change:

- `listen = "127.0.0.1:5354"`
- `control_listen = "127.0.0.1:9102"`
- `metrics_listen = "127.0.0.1:9103"`
- `peer_nameservers = ["ns0.example."]`

## 6. Start both daemons

```bash
export DWG_CONTROL_TOKEN="$(cat "$ROOT/a/secrets/control.token")"

( cd "$ROOT/a" && dwg-dnssec-signer-inline serve --config inline.toml ) &
( cd "$ROOT/b" && dwg-dnssec-signer-inline serve --config inline.toml ) &
sleep 2

dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 status
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9102 status
```

## 7. Import peer public keys (owner-mediated)

Identify which peer files are ZSK (flags 256) vs KSK/SEP (257):

```bash
grep -H '^example\.' "$ROOT/a/peers/"*.key
```

Import into each side (paths are **daemon-local**):

```bash
# On A: add B's ZSK + SEP
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 \
  peer-dnskey-add example. \
  --key peers/Kexample.+013+BBBBB.key --provider provider-b
# repeat for the SEP .key if separate

# On B: add A's ZSK + SEP
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9102 \
  peer-dnskey-add example. \
  --key peers/Kexample.+013+AAAAA.key --provider provider-a
```

Or paste presentation RDATA:

```bash
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 \
  peer-dnskey-add example. \
  --presentation "256 3 13 <base64…>" --provider provider-b
```

Publish and inspect:

```bash
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 publish example.
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9102 publish example.

dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 peer-dnskey-list example.
dig @127.0.0.1 -p 5353 example. DNSKEY +norecurse +multi
dig @127.0.0.1 -p 5354 example. DNSKEY +norecurse +multi
```

Expect ≥3 DNSKEY RRs per view (local SEP + local ZSK + peer ZSK). With SEP
peers imported and CDS enabled in signing/publish path, CDS should show both
providers’ SEPs (lab compose asserts ≥2 CDS lines).

## 8. CSYNC (parental NS sync)

When the parent should learn the union of NS from either child:

```bash
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 \
  csync-set example. --types NS,A,AAAA --immediate
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9102 \
  csync-set example. --types NS,A,AAAA --immediate
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 publish example.
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9102 publish example.
dig @127.0.0.1 -p 5353 example. CSYNC +norecurse
```

Pair with a [`dwg-dnssec-parent-agent --mode parental`](parent-agent.md) agent
so the parent applies NS and in-bailiwick A/AAAA from CSYNC once every
provider serves it.

## 9. Parent DS

Publish both SEPs at the parent (CDS-poll or manual). For automated CDS:

- Preferred: one parental agent (`--mode parental`, DNS source) run by the
  parent. It requires the same validated CDS union on every provider's
  nameserver, so a roll on A never deletes B’s DS. Signers set
  `[zones.parent_ds] auto_ack = true`.
- Legacy: one AXFR-source agent per provider with `cds_poll_scope = "owned"` +
  `--cds-owned-tags` (refreshed from `peer-dnskey-list` → `owned_sep_key_tags`).

```bash
# After a KSK roll on A, when status says waiting_on_parent:
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 \
  rollover-ack --zone example. --kind parent_ds_seen
```

## 10. Rolls (owner sync)

| Event on A | What B must do |
|------------|----------------|
| New ZSK published | `peer-dnskey-add` A’s new ZSK; later `peer-dnskey-remove` retired tag |
| New KSK / SEP | Import new SEP into B’s peer set (CDS union); parent adds DS. After A withdraws CDS, re-add with `--publish-cds false` until the old SEP leaves DNSKEY |
| Algorithm change | Coordinate; use `multi_alg_policy = "multi-alg-rules"` if algorithms differ |

```bash
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 \
  rollover-start example. --method zsk_pre_publication
dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 \
  rollover-watch --zone example.
```

## Offline Model 2 (no daemon)

```bash
# Sign as A, merging B's public ZSK into apex DNSKEY:
dwg-dnssec-signer sign \
  --zone example. --input example.zone --output example.signed \
  --key-dir keys-a/ \
  --extra-dnskey keys-b/Kexample.+013+ZZZZZ.key \
  --dnskey keep \
  --denial nsec3optout --cds --cdnskey
```

## Compose lab (full stack)

When you want distributions, fake-root, dual parent-agents, and continuous
rolls instead of this loopback sketch:

```bash
./demo/scripts/00-bootstrap.sh
cd demo && docker compose up --build -d
./demo/scripts/30-multi-signer-csync.sh
./demo/scripts/31-dual-fastroll-watch.sh   # optional if dual-driver is up
```

UI: `http://127.0.0.1:19180/dual0/` and `/dual1/` (basic auth `demo` / `demo`).

## Offline CLI cousin

Same Model 2 shape without the daemon: `--extra-dnskey` / `--dnskey keep` as
above. Disjoint algorithms: `--multi-alg-policy multi-alg-rules`.
