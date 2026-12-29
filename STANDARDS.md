# Standards

Protocols, RFCs, and Internet-Drafts implemented or followed by
the experimental `dwg-dnssec-signer` (offline),
`dwg-dnssec-signer-inline`, and `dwg-dnssec-parent-agent` binaries.

Draft revisions below match the versions the tree currently tracks; drafts
change — see the linked documents for the latest.

Links use the [IETF Datatracker](https://datatracker.ietf.org/) HTML form for
RFCs and drafts, and the [RFC Editor](https://www.rfc-editor.org/) for errata.

## Internet-Drafts

| Draft | Role in this project |
|-------|----------------------|
| [draft-westerbaan-dnssec-mldsa-04](https://datatracker.ietf.org/doc/html/draft-westerbaan-dnssec-mldsa-04) | DNSSEC algorithm **18** (ML-DSA-44 / `MLDSA44`) |
| [draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07](https://datatracker.ietf.org/doc/html/draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07) | DNSSEC algorithm **19** (MTL-ML-DSA-44 / `MTLMLDSA44`) |
| [draft-hdong-dnsop-ml-dsa-mtl-dnssec-sigtag-ext-02](https://datatracker.ietf.org/doc/html/draft-hdong-dnsop-ml-dsa-mtl-dnssec-sigtag-ext-02) | Lab / interop: EDNS SigTag so NSD can omit a cached MTL ladder |
| [draft-aklpdw-dnsop-zonemd-incremental-00](https://datatracker.ietf.org/doc/html/draft-aklpdw-dnsop-zonemd-incremental-00) | Experimental ZONEMD **MERKLE3** collation (private-use scheme **240**) |
| [draft-axu-dnsop-catalog-zone-xfr-properties-02](https://datatracker.ietf.org/doc/html/draft-axu-dnsop-catalog-zone-xfr-properties-02) | Catalog XFR properties (`primaries`, `notify`, `allow-transfer`, …) for the inline daemon |
| [draft-ietf-dnsop-multi-alg-rules-00](https://datatracker.ietf.org/doc/html/draft-ietf-dnsop-multi-alg-rules-00) | Opt-in selective RRSIG coverage (`--multi-alg-policy multi-alg-rules` / `signing.multi_alg_policy`); see § Multi-algorithm coverage |
| [draft-ietf-deleg-13](https://datatracker.ietf.org/doc/html/draft-ietf-deleg-13) | DELEG (TYPE 61440) and DELEGPARAM (TYPE 54); parse/sign at the cut; DELEGPARAM is ordinary data |
| [draft-ietf-dnsop-delext-14](https://datatracker.ietf.org/doc/html/draft-ietf-dnsop-delext-14) | Delegation Types at cuts; DNSKEY ADT flag (bit 14); NSEC/NSEC3 bitmaps include DELEG |

Underlying ML-DSA crypto for algs 18/19: [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

## DNSSEC core

| Document | Support |
|----------|---------|
| [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033) | DNSSEC introduction / threat model (signing + verify) |
| [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) | DNSKEY, RRSIG, NSEC, DS; canonical owner/RDATA order; key tag (App. B); name-bearing RDATA lowercasing (§6.2) |
| [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) | Protocol signing rules (e.g. no DS at child apex in NSEC/NSEC3 bitmaps at cuts) |
| [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) | Clarifications; algorithm rollover method |

## Signature algorithms

| Alg | Mnemonic | Document |
|-----|----------|----------|
| 8 | RSASHA256 | [RFC 5702](https://datatracker.ietf.org/doc/html/rfc5702); RSA key encoding [RFC 3110](https://datatracker.ietf.org/doc/html/rfc3110) (RSA keys **&lt; 2048 bits** unsupported) |
| 13 | ECDSAP256SHA256 | [RFC 6605](https://datatracker.ietf.org/doc/html/rfc6605) |
| 14 | ECDSAP384SHA384 | [RFC 6605](https://datatracker.ietf.org/doc/html/rfc6605) |
| 15 | ED25519 | [RFC 8080](https://datatracker.ietf.org/doc/html/rfc8080); KATs use [Verified Errata 4935](https://www.rfc-editor.org/errata/eid4935) |
| 16 | ED448 | [RFC 8080](https://datatracker.ietf.org/doc/html/rfc8080) + [RFC 8032](https://datatracker.ietf.org/doc/html/rfc8032) (Ed448 empty-message vector); same errata for examples |
| 18 | MLDSA44 | [draft-westerbaan-dnssec-mldsa-04](https://datatracker.ietf.org/doc/html/draft-westerbaan-dnssec-mldsa-04) |
| 19 | MTLMLDSA44 | [draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07](https://datatracker.ietf.org/doc/html/draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07) |

Multi-algorithm signing (several algorithms in one zone) is supported.

### Multi-algorithm coverage

Default signing follows RFC 4035: every published DNSKEY algorithm must
produce RRSIGs (`--multi-alg-policy all`).

Opt-in **draft-ietf-dnsop-multi-alg-rules** (`multi-alg-rules`) relaxes that
when the DS/trust-anchor algorithm set (default: published local DNSKEY
algorithms) contains at least one **UNIVERSAL** algorithm (currently **8** and
**13**) and no **FORMERLY-UNIVERSAL** algorithm: the signer must emit RRSIGs
for ≥1 UNIVERSAL algorithm; RRSIGs for other advertised algorithms are
optional. Verify with `verify --multi-alg-rules` (conflicts with
`--publication`).

**What this is for**

- Multi-signer / provider transfer where each side signs with its own
  algorithm while the shared DNSKEY (or DS) set advertises more than one
  (Model 2 disjoint UNIVERSAL peers; see § Multi-signer DNSSEC)
- Pre-publishing a DNSKEY for an algorithm that is not yet signing
- Explicitly limiting RRSIGs with `--rrsig-algorithms` / `signing.rrsig_algorithms`
  (for example `13` only while a peer’s public key uses another algorithm)

**What this is not**

Publishing a NEVER-UNIVERSAL DNSKEY (e.g. algorithm 18/19) on a single signer
and never emitting matching RRSIGs does **not** make the zone “PQC-ready.”
Resolvers need a DS/TA path and RRSIGs. Orphan DNSKEYs are ballast unless a
peer signs with them or you are mid-rollover toward using them.

CLI: `--multi-alg-policy`, `--rrsig-algorithms`, `--ds-algorithms`.  
Inline TOML: `signing.multi_alg_policy`, `signing.rrsig_algorithms`,
`signing.ds_algorithms`. Implementation: [`src/crypto/multi_alg.rs`](src/crypto/multi_alg.rs).

## Denial of existence

| Document | Support |
|----------|---------|
| [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) / [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) | **NSEC** chains and type bitmaps |
| [RFC 5155](https://datatracker.ietf.org/doc/html/rfc5155) | **NSEC3** / NSEC3PARAM; opt-out; empty non-terminals (including omitting ENTs that lead only to opted-out delegations); SHA-1 hash; base32hex owner labels |
| [RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648) §7 | Base32hex (NSEC3 owner encoding) |
| [RFC 9276](https://datatracker.ietf.org/doc/html/rfc9276) | Best practice: **0** extra iterations, empty salt (non-zero / non-empty warn) |
| [RFC 9077](https://datatracker.ietf.org/doc/html/rfc9077) | NSEC/NSEC3 TTL = `min(SOA TTL, SOA MINIMUM)` (override only with `--allow-nonstandard-denial-ttl`) |
| [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) | Negative caching TTL basis used with RFC 9077 |

## DS, CDS, CDNSKEY

| Document | Support |
|----------|---------|
| [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) | DS RDATA / digest over owner ‖ DNSKEY |
| [RFC 4509](https://datatracker.ietf.org/doc/html/rfc4509) | DS digest type **2** (SHA-256) |
| [RFC 6605](https://datatracker.ietf.org/doc/html/rfc6605) | DS digest type **4** (SHA-384) with ECDSA (also used generally for digests) |
| [RFC 7344](https://datatracker.ietf.org/doc/html/rfc7344) | CDS / CDNSKEY signaling |
| [RFC 8078](https://datatracker.ietf.org/doc/html/rfc8078) | Automated DS updates via CDS/CDNSKEY; delete-all sentinel (`CDS 0 0 0 0` / `CDNSKEY 0 3 0 AA==`) |
| [RFC 9615](https://datatracker.ietf.org/doc/html/rfc9615) | Signer publishes `_dsboot.<child>._signal.<ns>` CDS/CDNSKEY copies for `[zones.signals] children` (`ctl signals-set`). Parental agent `--bootstrap-resolver` requires the AD bit and a matching in-zone RRset. |

Digest types **1** (SHA-1) and others are not offered for DS/CDS generation.

## Zone digest (ZONEMD)

| Document | Support |
|----------|---------|
| [RFC 8976](https://datatracker.ietf.org/doc/html/rfc8976) | ZONEMD; **SIMPLE** collation (scheme 1); SHA-384 / SHA-512 digests; TTL SHOULD match SOA. Inbound XFR verifies a present upstream ZONEMD before strip-and-resign unless `--ignore-bad-import-zonemd` |
| [draft-aklpdw-dnsop-zonemd-incremental-00](https://datatracker.ietf.org/doc/html/draft-aklpdw-dnsop-zonemd-incremental-00) | Experimental **MERKLE3** (scheme 240); offline + inline |

## Key lifecycle and rollover

| Document | Support |
|----------|---------|
| [RFC 6781](https://datatracker.ietf.org/doc/html/rfc6781) | Operational practices; ZSK pre-publication / double-signature; KSK double-DS; liberal algorithm roll |
| [RFC 7583](https://datatracker.ietf.org/doc/html/rfc7583) | Timing intervals (publication, retire, safety margins) |
| [RFC 5011](https://datatracker.ietf.org/doc/html/rfc5011) | Trust-anchor update; **REVOKE** bit on DNSKEY (`settime` / emergency revoke path) |
| [RFC 8078](https://datatracker.ietf.org/doc/html/rfc8078) | CDS/CDNSKEY-driven parent DS add/remove during KSK/CSK rolls |
| [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) | Algorithm rollover clarifications |

**Opt-in offline (air-gapped) KSK:** own KSR/SKR ceremony (`ksk request` / `sign` /
`import`); online host holds `Engine: offline` SEP stubs only; offline `sign --skr`
and inline `[zones.offline_ksk]` splice DNSKEY/CDS/CDNSKEY RRSIGs from the SKR.
Not BIND/`dnssec-ksr` interop. See [docs/src/guides/offline-ksk.md](docs/src/guides/offline-ksk.md).

## Master files, names, and RR presentation

| Document | Support |
|----------|---------|
| [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) / [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) | Domain names; master-file syntax (`$ORIGIN`, `$TTL`, `$INCLUDE`); TCP length framing |
| BIND `$GENERATE` | Supported in the zonefile parser (ISC extension; not an IETF RFC) |
| [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) | Unknown RR type presentation (`TYPE####` / `\#` wire) |
| [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) | TTL rules (RRset consistency; 2³¹−1 ceiling) |
| [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) | Serial number arithmetic (SOA serial; RRSIG time windows) |
| [RFC 3123](https://datatracker.ietf.org/doc/html/rfc3123) | APL presentation / wire |
| [RFC 3403](https://datatracker.ietf.org/doc/html/rfc3403) | NAPTR presentation / wire |
| [RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460) | SVCB / HTTPS presentation / wire |
| [RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672) | DNAME; data below a DNAME is refused |

Presentation parse accepts A, AAAA, NS, CNAME, DNAME, PTR, MX, SRV, SOA, TXT,
APL, DS, CDS, DNSKEY, CDNSKEY, CAA, TLSA, SSHFP, ZONEMD, DELEG, DELEGPARAM,
DSYNC, NAPTR, SVCB, and HTTPS. Other types use RFC 3597 `TYPE####` / `\#`.
Signed output uses native presentation for A, AAAA, NS, CNAME, DNAME, PTR, MX,
SRV, SOA, TXT, DS, CDS, DNSKEY, CDNSKEY, NSEC, NSEC3, NSEC3PARAM, RRSIG,
ZONEMD, DELEG, DELEGPARAM, NAPTR, SVCB, and HTTPS; remaining types emit `\#`.

`sign` and `verify` refuse illegal CNAME/DNAME shape (including data below a
DNAME) and mixed RRset TTLs (RFC 2181).

DNSSEC meta-types (RRSIG / NSEC / NSEC3 / NSEC3PARAM) are stripped and regenerated on sign.

Named text families (`text/master`, `text/unsigned`, `text/signed`) and the
proposed project binary layout (`dwgz` v1) are specified in
[docs/src/reference/zone-formats.md](docs/src/reference/zone-formats.md).
BIND raw/compressed zone I/O remains out of scope.

## Inline daemon (experimental)

These apply to `dwg-dnssec-signer-inline` and related tooling unless noted.

### Catalogs and transfers

| Document | Support |
|----------|---------|
| [RFC 9432](https://datatracker.ietf.org/doc/html/rfc9432) | Catalog zones (member PTR discovery; `group` TXT → templates) |
| [draft-axu-dnsop-catalog-zone-xfr-properties-02](https://datatracker.ietf.org/doc/html/draft-axu-dnsop-catalog-zone-xfr-properties-02) | Per-catalog XFR property RRs (optional `[catalogs.xfr_properties]`) |
| [RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936) | AXFR |
| [RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995) | IXFR |
| [RFC 1996](https://datatracker.ietf.org/doc/html/rfc1996) | NOTIFY (UDP/TCP; optional TLS on TCP leg) |
| [RFC 9859](https://datatracker.ietf.org/doc/html/rfc9859) | **DSYNC** (type 66) + generalized **NOTIFY(CDS)** / **NOTIFY(CSYNC)**; child discovery under `_dsync`; parent-agent `--dsync-listen` nudges CDS/CSYNC polls (timing only); optional Report-Channel on the NOTIFY |
| [RFC 9567](https://datatracker.ietf.org/doc/html/rfc9567) | EDNS Report-Channel (option 18) on DSYNC NOTIFY (`[zones.dsync] report_agent`); parental agent sends `_er.<qtype>.<child>.<ede>._er.<agent>` TXT queries over TCP |
| [RFC 10026](https://datatracker.ietf.org/doc/html/rfc10026) | Parental agent reports bootstrap, DS removal, rejected or inconsistent updates, and DS mismatch: report query, else SMTP to SOA RNAME, plus `--report-webhook`; at most two immediate reports, then exponential back-off |
| [RFC 9975](https://datatracker.ietf.org/doc/html/rfc9975) | Parental agent: child nameserver addresses from a validating resolver (`--resolver`, AD required), every address queried, unreachable nameservers retried with exponential back-off |
| [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) | DNS over TCP (length-prefixed messages) |
| [RFC 7828](https://datatracker.ietf.org/doc/html/rfc7828) | edns-tcp-keepalive (option 11) on TCP/TLS; `[daemon] tcp_keepalive_secs` (default 60); outbound XFR sends the option when `xfr_keepalive` is on |
| [RFC 7830](https://datatracker.ietf.org/doc/html/rfc7830) | EDNS padding (option 12) on XFR over TLS and QUIC; `[daemon] xfr_pad_block` default 468 |
| [RFC 9103](https://datatracker.ietf.org/doc/html/rfc9103) | DNS Zone Transfer over TLS (**XoT**); ALPN as in [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858) |
| [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250) | DNS over QUIC (**DoQ** / **XoQ**); inbound AXFR/IXFR/NOTIFY via `[daemon.quic]` (ALPN `doq`; shares `[daemon.tls]` material) |
| [RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698) | TLSA under catalog `primaries` → prefer XoT on port **853** (DoQ remains explicit `[daemon.quic]` config) |

### UPDATE, TSIG, EDNS

| Document | Support |
|----------|---------|
| [RFC 2136](https://datatracker.ietf.org/doc/html/rfc2136) | Dynamic UPDATE (prerequisites, CLASS ANY/NONE deletes); parent-agent DS add/delete; DDNS egress |
| [RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945) | TSIG (HMAC-SHA256 / SHA384 / SHA512); multi-message TCP digest behaviour aligned with [RFC 2845](https://datatracker.ietf.org/doc/html/rfc2845) practice |
| [RFC 2931](https://datatracker.ietf.org/doc/html/rfc2931) | SIG(0) request signatures (algs 8/13/14/15/16/18/19); inbound `allow_update_sig0` / `transfer_sig0_keys`; outbound `--sig0-key` and `upstream_sig0_key`. A message may carry TSIG or SIG(0), not both |
| [RFC 2930](https://datatracker.ietf.org/doc/html/rfc2930) | TKEY (type 249) GSS-API mode for GSS-TSIG negotiation |
| [RFC 3645](https://datatracker.ietf.org/doc/html/rfc3645) | GSS-TSIG (`gss-tsig.` / `gss.microsoft.com.`) behind cargo feature `gssapi`; inbound `allow_gss_principals`; outbound `--gss-keytab` / `--gss-principal` and `upstream_gss` / `notify_gss` |
| [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) | EDNS(0) OPT |
| [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) | Extended DNS Errors (e.g. Prohibited) |
| [RFC 9660](https://datatracker.ietf.org/doc/html/rfc9660) | EDNS ZONEVERSION (option 19); inline `provide_zoneversion` (default on); TYPE 0 SOA-SERIAL = serving SOA |
| [RFC 9567](https://datatracker.ietf.org/doc/html/rfc9567) | EDNS Report-Channel (option 18); child `[zones.dsync] report_agent` on DSYNC NOTIFY |
| [draft-ubbink-dnsop-backend-serial-zoneversion-00](https://datatracker.ietf.org/doc/html/draft-ubbink-dnsop-backend-serial-zoneversion-00) | Opt-in BACKEND-SERIAL (Private Use type **246**) + `_backend-version` TXT from `unsigned_soa_serial` (`provide_backend_version` / `--backend-version`). **No released secondary/client consumes BACKEND-SERIAL yet** (BIND/Knot = SOA-SERIAL only; PowerDNS WIP only). Portable unsigned-serial signal remains `apex_txt` |

### Certificates for XoT

| Document | Support |
|----------|---------|
| [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555) | ACME **HTTP-01** for inbound XoT certs (`[daemon.tls.acme]`) |

## Related RFCs used in implementation detail

| Document | Where it shows up |
|----------|-------------------|
| [RFC 8032](https://datatracker.ietf.org/doc/html/rfc8032) | Ed448 raw crypto vector |
| [RFC 3110](https://datatracker.ietf.org/doc/html/rfc3110) | RSA DNSKEY public key wire format |
| [RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648) | Base32hex for NSEC3 |
| [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) | RRSIG inception/expiration serial-time arithmetic |
| [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) | TTL validation in `verify` |
| [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) | Negative caching TTL |
| [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) | Unknown-type presentation on output |
| [RFC 3123](https://datatracker.ietf.org/doc/html/rfc3123) | APL |
| [RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672) | DNAME (parsed / signed; occlusion rules in zone scan) |

## Multi-signer DNSSEC (experimental)

| Document | Support |
|----------|---------|
| [RFC 8901](https://datatracker.ietf.org/doc/html/rfc8901) | **Model 2** peer: import other providers’ **public ZSKs** into apex DNSKEY and **SEP/KSKs** into CDS/CDNSKEY (`[zones.multi_signer]`, `ctl peer-dnskey-*`, offline `--extra-dnskey` / `--dnskey keep`). Local KSK/CSK signs the merged DNSKEY RRset; peers are never used as data signers. |
| [RFC 7477](https://datatracker.ietf.org/doc/html/rfc7477) | Signer-owned apex **CSYNC** publish/clear (`ctl csync-set --types NS,A,AAAA`, `csync-clear`, `PUT/DELETE /v1/zones/{apex}/csync`). Multi-signer join/leave sets the A and AAAA bits when any NS is in bailiwick. Parent-agent `--csync-poll` applies NS, A, and AAAA; any other type bit skips the CSYNC. |
| [RFC 9859](https://datatracker.ietf.org/doc/html/rfc9859) | After CDS/CDNSKEY/CSYNC changes, optional child `[zones.dsync]` sends NOTIFY to discovered (or static) endpoints; parent-agent listens and preempts poll timers. `report_agent` adds RFC 9567 Report-Channel. |
| [RFC 10026](https://datatracker.ietf.org/doc/html/rfc10026) | Parental agent reports RFC 10026 §5.2 cases to the child operator (report query or SOA RNAME mail) and to `--report-webhook`. |
| [RFC 8078](https://datatracker.ietf.org/doc/html/rfc8078) | CDS/CDNSKEY: union CDS with peer SEPs; **delete-all sentinel refused** while peer keys are configured. Parent CDS-poll: `--cds-owned-tags` bootstraps ownership; each poll **refreshes** from the signer’s `owned_sep_key_tags` so KSK rolls stay correct. Removals stay scoped to owned tags; adds still follow full CDS. |
| [draft-ietf-dnsop-dnssec-automation](https://datatracker.ietf.org/doc/html/draft-ietf-dnsop-dnssec-automation) | Caps 1–6 for Model 2 peer, plus **experimental** decentralized join/leave (§5.3 / §5.4): each signer observes parent DS/NS and peer DNSKEY, computes DS/DNSKEY/NS/RRSIG wait times, and advances automatically. `multi_signer.step_timeout` stalls a parent wait for operator attention. Manual `ctl ms-*` acks remain an override. |

**Algorithm coupling:** under the default signing policy (`multi-alg-policy=all` /
RFC 4035), peer DNSKEYs must share an algorithm with a published local key.
With **`multi-alg-policy=multi-alg-rules`** (and selective rules allowed — DS/TA
has ≥1 UNIVERSAL and no FORMERLY-UNIVERSAL), peers may use a **different**
algorithm (typically another UNIVERSAL such as 8 vs 13). Each provider still
signs only with its own keys; the peer public key is apex/CDS ballast for the
Model 2 union. Orphan NEVER-UNIVERSAL peer keys without a signing peer remain
useless for validation. Sketch: `demo/scripts/32-dual-disjoint-alg-sketch.sh`.

Keytags must not collide locally; **do not rely on reserved keytag ranges across
providers** — track owned SEP tags instead. Empty `owned_key_tags` keeps legacy
exact-match CDS-poll (unsafe with multi-DS).

Providers do **not** communicate with each other. ZSK (and peer SEP) imports are zone-owner mediated (`ctl peer-dnskey-*` / lab `31-dual-fastroll-watch.sh`). Private keys never leave the owning signer.

## Explicitly out of scope (unless later requested)

See also [AGENTS.md](AGENTS.md) / [README.md](README.md): outbound DoQ client/NOTIFY, BIND raw/compressed zone I/O, stdin/stdout zone streaming, BIND `.state` files, `dnssec-signzone` flag compatibility, OpenSSL-backed Ed448, and rate limiting are not product goals for v1.
