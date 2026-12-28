# Hostname DNS targets

The inline daemon and parent-agent **accept DNS names** in outbound peer
fields that name a host to talk to (`host:port`). **IP addresses remain the
recommended, stable path.** A hostname is a warning at config load / startup
(and when a catalog member inherits a template that uses a name). The daemon
**starts anyway**. Warnings are never fatal.

This page is the operator contract for that behaviour. Inline remains
**experimental**.

## Why this exists

Operators often have a name (`primary.dns.svc.cluster.local`, a parent NS
hostname) and no stable address. BIND refuses names for `also-notify` and
similar settings because answers can differ by resolver and by time, and
because looking names up creates a dependency on DNS itself.

This software allows the name so a lab or cluster can boot, and then defines
exactly what happens at runtime.

## Not recommended

Use IP addresses (`192.0.2.53:53`, `[2001:db8::53]:53`) for every outbound
DNS peer. Names are allowed for convenience. They are **not** the recommended
configuration.

Answers for the same name **can be inconsistent** across resolvers and across
time (split horizon, anycast, short TTLs, stale caches). That is why names
are not recommended. The daemon does not treat a successful lookup as proof
that every client or every replica sees the same address set.

## Warning behaviour

| Event | What happens |
|-------|----------------|
| Config / CLI contains a hostname target | Warning on stderr and a `dns_target.hostname` wide event (`level=warn`). Startup continues. |
| Catalog member is applied from a template that uses a name | Same warning, with the member apex in the field path. |
| Soft reload loads a name | Same warning. Reload is not refused. |
| IP literal | No hostname warning. |

Invalid syntax (empty host, bad port, unbracketed garbage) is still a config
error and **does** refuse start. A name that fails to resolve at startup is
**not** a start error.

## Which resolver

Lookups do **not** use `getaddrinfo`. The process embeds the Hickory
**stub** resolver (`hickory-resolver`) and reads the host
`/etc/resolv.conf` (and, unless DNSSEC `require` is on, `/etc/hosts`):

- `nameserver` addresses (port 53)
- `search` / `domain` and `options ndots:N` (default `ndots:1`), so
  unqualified names such as a compose service `primary` still resolve

This is a stub, not a recursor from the root. Queries are ordinary
recursive A and AAAA lookups (RD=1) to those nameservers, over UDP, with
TCP retry on error or truncation.

Point `resolv.conf` at a resolver that does **not** depend on zones this
daemon (or its validators) alone can answer. See [Circular
dependency](#circular-dependency) below.

There is no TOML knob for nameserver addresses. Change the host
`resolv.conf` (or the container’s DNS policy).

### DNSSEC knob

`[daemon].hostname_target_dnssec` (CLI `--hostname-target-dnssec` on
`serve` and on `dwg-dnssec-parent-agent`):

| Value | Default | Behaviour |
|-------|---------|-----------|
| `off` | yes | Accept unsigned and signed A/AAAA answers. Local DNSSEC validation is off. Lab names such as compose `primary` and Kubernetes `*.svc.cluster.local` keep working. |
| `require` | no | Hickory validates locally against the IANA root trust anchors. Every A, AAAA, and chased CNAME that produced the address set must be **Secure**. The process does **not** trust an AD bit from the upstream recursor. `/etc/hosts` is not used. |

With `require`:

- **Bogus** answers are a lookup failure (last-known-good if one exists).
- **Insecure** answers (unsigned zone, proven insecure delegation) are a
  lookup failure. The operator asked for authenticated addresses.
- **Indeterminate** answers (validation could not be completed) are a
  lookup failure.

The upstream recursor must return DNSSEC records (DO). A recursor that
strips signatures makes `require` lookups fail. Unsigned lab names fail
under `require`; keep the default `off` unless every hostname target is
in a signed zone with a chain to the root.

Soft reload applies a change of this knob live and clears the hostname
address cache.

Lookup timeout, attempts, refresh floor, and failure retry are
`[daemon].hostname_query_timeout_secs` (default 2),
`hostname_query_attempts` (default 2), `hostname_min_refresh_secs`
(default 5), and `hostname_failure_retry_secs` (default 5).

## Resolution algorithm

For each configured target:

1. Parse `host:port`. Forms: `ipv4:port`, `[ipv6]:port`, `hostname:port`,
   bare hostname, bare IP. A bare name or bare IP uses that field’s default
   port (**53** for every field on this page). Unbracketed
   `2001:db8::1:53` is accepted as IPv6 address `2001:db8::1` port 53
   (legacy). Prefer brackets.
2. If the host is an **IP literal**, use that one address. No DNS. No
   warning.
3. If the host is a **name**, look up **A and AAAA**. Both families are
   included when both exist. Every address becomes a target. The daemon
   does not pick a random address or only the first.
4. If the answer is a **CNAME**, Hickory follows the chain and collects
   A/AAAA at the final name. A CNAME loop or a chain the stub refuses is
   a lookup failure. DNAME is not part of this contract.
5. The cache TTL is the **minimum** TTL among the A, AAAA, and CNAME
   records that produced the current address set. If A and AAAA disagree,
   the shorter TTL wins.
6. Observed TTL is floored at **5 seconds** (`MIN_REFRESH_SECS`) so a
   0-TTL answer cannot spin the stub. There is no upper cap: a long TTL is
   honoured until it expires.

IPv6 addresses are ordered before IPv4 in the expanded list. Order does not
change the rule that **all** addresses are used.

## Refresh

A cached set is reused until its TTL (after the 5 second floor) expires.
The next send, query, or XFR that needs that name looks it up again.
Targets can therefore change as often as the minimum TTL of the records
that produced the set (never faster than every 5 seconds).

Consumers always read the current cache: a NOTIFY after refresh uses the
new address set.

## Lookup failure

| Condition | After a previous success | First lookup (no cache) |
|-----------|--------------------------|-------------------------|
| Timeout | Keep last known good; warn; retry in 5 seconds | That use fails; daemon stays up |
| SERVFAIL | Keep last known good; warn; retry in 5 seconds | Same |
| NXDOMAIN | Keep last known good; warn; retry in 5 seconds | Same |
| NODATA / empty A+AAAA | Keep last known good; warn; retry in 5 seconds | Same |
| DNSSEC bogus / insecure / indeterminate (`require`) | Keep last known good; warn; retry in 5 seconds | Same |
| Empty answer after a previous non-empty set | Keep last known good | — |

Last-known-good is per hostname+port for the life of the process. A restart
clears the cache.

## Fan-out versus pull

**Send / fan-out** (every resolved address is contacted):

- Outbound NOTIFY (`[zones.egress].notify`, `--notify`)
- Outbound DDNS UPDATE (`[zones.egress].ddns`, `--ddns-peer`)
- DSYNC static `endpoints`
- Parent-agent `--parent` UPDATE (the UPDATE is sent to every A/AAAA)
- Parent DS / DNSKEY evidence when `servers` is set: each resolved address
  is an evidence target (all must succeed and agree)

**Pull / query** (try each resolved address until one TCP connection
succeeds, then use that session):

- Upstream IXFR/AXFR (`[zones.ingress].upstream`, `--upstream`)
- Parent-agent `--child-server` AXFR
- Parent DS / DSYNC / DNSKEY queries that walk a list until one server
  answers

NOTIFY and DDNS therefore notify or update **all** addresses behind a name.
XFR still transfers from one reachable address among the set.

## Circular dependency

If this daemon, or a validator/recursor that depends on zones this daemon
signs, is the only path that can resolve those names, lookups can fail or
loop:

- The signer needs DNS to find the primary, but the primary (or the
  recursor) needs the signed zone from the signer.
- A parent-agent that resolves `--parent` through a recursor that uses the
  child zone can stall a roll.

Prefer IP addresses, or an **independent** resolver in `resolv.conf` that
does not need the zones being signed.

## Fields that accept names

`host` may be a DNS name. Default port 53 when omitted.

| Surface | Fields |
|---------|--------|
| `[zones.ingress]` / templates / catalogs | `upstream` |
| `[zones.egress]` / templates / catalogs | `notify`, `ddns` |
| `[zones.parent_ds]` | `servers`, `bootstrap`, `resolvers` |
| `[zones.dnskey_evidence]` | `servers`, `bootstrap` |
| `[zones.dsync]` | `resolvers`, `endpoints` |
| CLI `serve` | `--upstream`, `--notify`, `--ddns-peer` |
| `dwg-dnssec-parent-agent` | `--parent`, `--child-server` |

Catalog **XFR properties** (`primaries` / `notify` as A/AAAA in the catalog
zone) stay IP addresses from those records.

## Fields that stay IP-only

These identify **inbound** peers or local binds, not a name this process
looks up to send DNS:

- `[daemon].listen`, `metrics_listen`, `control_listen`, `review_listen`
- `[zones.acl]` `allow_update` / `allow_notify` / `allow_transfer` (and
  `review_allow_transfer`)
- Multi-signer `peer_ns` glue (`a` / `aaaa`) — those are addresses
  published in the zone
- Parent-agent `--listen` / `--dsync-listen`

HTTP hook URLs, OTLP endpoints, and HSM/KMIP `endpoint` are not DNS
protocol peers; they are unchanged.

## Example

IP addresses are preferred. The hostname form is accepted and warned:

```toml
[zones.ingress]
# Preferred:
upstream = "192.0.2.53:53"
# Accepted, not recommended (warning at load; TTL refresh; all A/AAAA tried):
# upstream = "primary.example.net:53"
upstream_tsig = "xfer.example."

[zones.egress]
notify = ["192.0.2.54:53"]
# notify = ["secondary.example.net:53"]
```
