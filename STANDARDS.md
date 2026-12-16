# Standards

Protocols, RFCs, and Internet-Drafts implemented or followed by
`dwg-dnssec-signer` (offline) and, where noted, the experimental
`dwg-dnssec-signer-inline` / `dwg-dnssec-parent-agent` binaries.

Draft revisions below match the versions the tree currently tracks; drafts
change — see the linked documents for the latest.

Links use the [IETF Datatracker](https://datatracker.ietf.org/) HTML form for
RFCs and drafts, and the [RFC Editor](https://www.rfc-editor.org/) for errata.

## Internet-Drafts

| Draft | Role in this project |
|-------|----------------------|
| [draft-westerbaan-dnssec-mldsa-04](https://datatracker.ietf.org/doc/html/draft-westerbaan-dnssec-mldsa-04) | DNSSEC algorithm **18** (ML-DSA-44 / `MLDSA44`) |
| [draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05](https://datatracker.ietf.org/doc/html/draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05) | DNSSEC algorithm **19** (MTL-ML-DSA-44 / `MTLMLDSA44`) |
| [draft-aklpdw-dnsop-zonemd-incremental-00](https://datatracker.ietf.org/doc/html/draft-aklpdw-dnsop-zonemd-incremental-00) | Experimental ZONEMD **MERKLE3** collation (private-use scheme **240**) |
| [draft-axu-dnsop-catalog-zone-xfr-properties-02](https://datatracker.ietf.org/doc/html/draft-axu-dnsop-catalog-zone-xfr-properties-02) | Catalog XFR properties (`primaries`, `notify`, `allow-transfer`, …) for the inline daemon |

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
| 19 | MTLMLDSA44 | [draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05](https://datatracker.ietf.org/doc/html/draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05) |

Multi-algorithm signing (several algorithms in one zone) is supported.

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

Digest types **1** (SHA-1) and others are not offered for DS/CDS generation.

## Zone digest (ZONEMD)

| Document | Support |
|----------|---------|
| [RFC 8976](https://datatracker.ietf.org/doc/html/rfc8976) | ZONEMD; **SIMPLE** collation (scheme 1); SHA-384 / SHA-512 digests; TTL SHOULD match SOA |
| [draft-aklpdw-dnsop-zonemd-incremental-00](https://datatracker.ietf.org/doc/html/draft-aklpdw-dnsop-zonemd-incremental-00) | Experimental **MERKLE3** (scheme 240); offline + inline |

## Key lifecycle and rollover

| Document | Support |
|----------|---------|
| [RFC 6781](https://datatracker.ietf.org/doc/html/rfc6781) | Operational practices; ZSK pre-publication / double-signature; KSK double-DS; liberal algorithm roll |
| [RFC 7583](https://datatracker.ietf.org/doc/html/rfc7583) | Timing intervals (publication, retire, safety margins) |
| [RFC 5011](https://datatracker.ietf.org/doc/html/rfc5011) | Trust-anchor update; **REVOKE** bit on DNSKEY (`settime` / emergency revoke path) |
| [RFC 8078](https://datatracker.ietf.org/doc/html/rfc8078) | CDS/CDNSKEY-driven parent DS add/remove during KSK/CSK rolls |
| [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) | Algorithm rollover clarifications |

## Master files, names, and RR presentation

| Document | Support |
|----------|---------|
| [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) / [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) | Domain names; master-file syntax (`$ORIGIN`, `$TTL`, `$INCLUDE`); TCP length framing |
| BIND `$GENERATE` | Supported in the zonefile parser (ISC extension; not an IETF RFC) |
| [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) | Unknown RR type presentation (`TYPE####` / `\#` wire) |
| [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) | TTL rules (RRset consistency; 2³¹−1 ceiling) |
| [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) | Serial number arithmetic (SOA serial; RRSIG time windows) |
| [RFC 3123](https://datatracker.ietf.org/doc/html/rfc3123) | APL presentation / wire |

Common RR types are parsed and signed.

DNSSEC meta-types (RRSIG / NSEC / NSEC3 / NSEC3PARAM) are stripped and regenerated on sign.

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
| [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) | DNS over TCP (length-prefixed messages) |
| [RFC 9103](https://datatracker.ietf.org/doc/html/rfc9103) | DNS Zone Transfer over TLS (**XoT**); ALPN as in [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858) |
| [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250) | DNS over QUIC (**DoQ** / **XoQ**); inbound AXFR/IXFR/NOTIFY via `[daemon.quic]` (ALPN `doq`; shares `[daemon.tls]` material) |
| [RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698) | TLSA under catalog `primaries` → prefer XoT on port **853** (DoQ remains explicit `[daemon.quic]` config) |

### UPDATE, TSIG, EDNS

| Document | Support |
|----------|---------|
| [RFC 2136](https://datatracker.ietf.org/doc/html/rfc2136) | Dynamic UPDATE (prerequisites, CLASS ANY/NONE deletes); parent-agent DS add/delete; DDNS egress |
| [RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945) | TSIG (HMAC-SHA256 / SHA384 / SHA512); multi-message TCP digest behaviour aligned with [RFC 2845](https://datatracker.ietf.org/doc/html/rfc2845) practice |
| [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) | EDNS(0) OPT |
| [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) | Extended DNS Errors (e.g. Prohibited) |
| [RFC 9660](https://datatracker.ietf.org/doc/html/rfc9660) | EDNS ZONEVERSION (option 19); inline `provide_zoneversion` (default on); TYPE 0 SOA-SERIAL = serving SOA |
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

## Explicitly out of scope (unless later requested)

See also [AGENTS.md](AGENTS.md) / [README.md](README.md): outbound DoQ client/NOTIFY, BIND raw/compressed zone I/O, stdin/stdout zone streaming, BIND `.state` files, `dnssec-signzone` flag compatibility, OpenSSL-backed Ed448, and rate limiting are not product goals for v1.
