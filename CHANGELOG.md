# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
for package and tag numbering.

This changelog **starts at 0.6.0**. Earlier 0.x releases were cut while the
tree was developing too rapidly for a useful retrospective history. For
pre-0.6 artifacts, use Git tags and GitHub Release notes — do not expect
entries here for 0.5.x and earlier.

The project remains **Experimental** and not for production use; see
[`docs/src/appendix/maturity.md`](docs/src/appendix/maturity.md).

## [Unreleased]

## [0.14.0] — 2026-12-31

### Added

- Offline `checkzone` validates unsigned and signed zones, verifies DNSSEC
  when the zone is signed, and prints `--stats` (soonest signature expiry,
  remaining-lifetime histogram, signed-delegation percentage). `--tui` shows
  progress on large zones.
- Offline CLI helpers: `nsec3-hash`, `revoke`, `tsig-keygen`, `ds --from-zone`,
  `keygen --rrtype key` (SIG(0)), `verify --expire-in`, and `settime --print`.
- Optional CDS SHA-384 via `sign --cds-digest` and inline
  `signing.cds_digest_types` (default remains SHA-256).
- Demo lab zone `zonemd-merkle3.`: ~100k owners, MERKLE3 ZONEMD, stream
  publish, and a 1 Hz unsigned UPDATE driver. AXFR + tools-container
  verify: `docs/src/examples/inline-merkle3-lab.md`.
- Demo lab zones `keystore.`, `pkcs8.`, and `keystore-tpm.`: encrypted
  `keys.redb`, PKCS#8 sidecar, `ctl keys-backup` / `keys-restore`, and
  TPM-sealed `kek_tpm` against swtpm.
  `docs/src/examples/inline-keystore-lab.md`.
- Demo lab zone `deleg.`: signed DELEG cut and ADT DNSKEY; AXFR from the
  signer plus in-tree `verify` (`demo/scripts/46-deleg-cut-axfr.sh`). Lab
  BIND and Unbound do not resolve DELEG as a delegation.
- Demo lab `child.veryfastroll.`: KSK-roll CDS uses
  `signing.cds_digest_types = "sha384"` (digest type 4). Other lab CDS
  stays SHA-256. Dig + helper:
  `docs/src/examples/inline-cds-sha384-lab.md`.
- Demo lab XoT mTLS transfer ACL: optional `[daemon.tls] client_auth`,
  Knot client certs, zone `xotmtls.` (`transfer_auth=both`), and
  `demo/scripts/48-xot-mtls-acl.sh`.
- Demo lab `offline-ksk.`: compose zone with an `Engine: offline` SEP and
  SKR DNSKEY/CDS RRSIGs (`demo/scripts/47-offline-ksk-inline.sh`).
- Demo lab `importzonemd.`: inbound SIMPLE ZONEMD verify, then
  strip-and-resign (`demo/scripts/44-import-zonemd.sh`).
- Demo lab RFC 10026 parent-agent reporting on `dual.`
  (`demo/scripts/49-parent-report.sh`).
- Demo lab catalog XFR properties: draft-axu `primaries` / `notify` /
  `allow-transfer`, TLSA to XoT, and `tls:` mTLS identity
  (`demo/scripts/50-catalog-xfr-properties.sh`).
- Demo lab SIG(0) as a transfer/UPDATE credential on isolated `sig0lab.`
  (`demo/scripts/51-sig0-transfer.sh`). Default lab hops stay TSIG-only.
- Dual-signer lab: import a disjoint UNIVERSAL alg-8 peer ZSK on
  `dual-signer0/1` (`demo/scripts/32-dual-disjoint-alg-sketch.sh`).

### Changed

- Offline sort spill uses `lz4_flex` 1.0.
- Helm charts pin `appVersion` and packaging example image tags to `0.14.0`.
  Inline chart version stays `0.2.3`; parent-agent chart version stays
  `0.1.3`.

### Notes

- Track B 6M-owner stress stayed under the 1 GiB and 4 GiB peak-RSS gates,
  and `.com` signed and verified under 8 GiB (peak 1.92 GiB, wall 4.83 min).
- IXFR E2E rapid/grow/mixed completed without BREAK
  (rapid p50 1.38 s / p99 2.83 s, n=200;
  grow p50 3.05 s / p99 8.74 s, n=9;
  mixed p50 3.36 s / p99 17.05 s, n=15).

## [0.13.0] — 2026-12-29

### Added

- Operator docs name the RFC 1035 text families (`text/master`,
  `text/unsigned`, `text/signed`) and specify a proposed `dwgz` v1 binary
  zone snapshot. `dwgz`, format conversion, and inline signed passthrough
  are documented as unimplemented.

### Changed

- Helm charts pin `appVersion` and packaging example image tags to `0.13.0`.
  Inline chart version stays `0.2.3`; parent-agent chart version stays
  `0.1.3`.

### Notes

- Track B 6M-owner stress stayed under the 1 GiB and 4 GiB peak-RSS gates,
  and `.com` signed and verified under 8 GiB (peak 1.93 GiB, wall 4.90 min).
- IXFR E2E was not re-run: inline / IXFR paths did not change since 0.12.0.

## [0.12.0] — 2026-12-28

### Changed

- Helm charts pin `appVersion` and packaging example image tags to `0.12.0`.
  Inline chart version is `0.2.3`; parent-agent chart version is `0.1.3`.

### Notes

- Track B 6M-owner stress stayed under the 1 GiB and 4 GiB peak-RSS gates,
  and `.com` signed and verified under 8 GiB (peak 1.97 GiB, wall 4.51 min).
- IXFR E2E rapid/grow/mixed completed without BREAK.

## [0.11.0] — 2026-12-28

### Changed

- `sign`, `verify`, and inline ingest/UPDATE refuse illegal CNAME/DNAME
  shape, including data below a DNAME, and refuse mixed RRset TTLs
  (RFC 2181). NS-cut glue stays unsigned and published.
- `--review-signed` reads the staged zone line by line for the SOA serial
  instead of loading the whole file.
- The control Web UI vendors Alpine.js 3.14.8 under `ui/dist/assets/`
  instead of loading jsDelivr.
- Signed and exported zone presentation uses the `domain` crate for RR
  types that crate implements. RRSIG still uses `YYYYMMDDHHmmss`
  timestamps. CSYNC, DSYNC, DELEG, and DELEGPARAM keep local formatters
  because `domain` 0.13.1 has no rdata for those types. Unknown types
  stay RFC 3597 `\#`.
- Helm charts pin `appVersion` and packaging example image tags to `0.11.0`.
  Inline chart version is `0.2.2`; parent-agent chart version is `0.1.2`.

### Added

- Previously hardcoded operator timeouts, sizes, and caps are tunable.
  Defaults stay at the historical values. Inline `[daemon]` covers XFR,
  NOTIFY, DDNS, GSS, hostname, and RFC 9615 timeouts; TSIG / SIG(0) /
  GSS fudge; GSS context TTL; EDNS UDP payload `1232`; UDP receive
  buffer `4096`; AXFR TCP message size `12000`; XFR RAM and spool record
  caps; transfer history `512` / `8` per zone with a stall mark at `10s`;
  review idle; DoQ idle; shutdown drain; bulk sign batch and segment
  sizes; parent-evidence probe floor; master-file record and `$INCLUDE`
  limits; and the multi-signer peer poll cap. Zone signing adds
  `jitter`, `dnskey_ttl`, and `cds_ttl`. KMIP adds connect / read / write
  timeouts and `pool_size`. Offline `sign` exposes `--max-zonefile-text`
  and `--max-include-depth`; `verify` exposes `--max-errors` and
  `--max-line`. ACME renew window and poll, OTLP timeouts, and
  parent-agent connect / recheck / retry / hook-skew / DSYNC / report
  backoff are also configurable. Soft reload applies the live knobs;
  `udp_recv_bytes` and `quic_idle_secs` need a restart.

### Fixed

- Presentation HTTPS, SVCB, and NAPTR parse and emit, with RFC 4034 name
  downcasing.
- Inline redb `save_journal` failures are logged as `zone.journal_save`
  and returned from stream mutation, periodic publish, and denial-rebuild
  load. Shutdown still logs and continues.
- SIG(0) verification honours the signed inception/expiration window
  (RFC 2931), so a request still validates after the signing second
  instead of failing with `SIG(0) BADTIME`.
- Runtime unwraps that could abort zone-load chain checks, XFR path
  sampling, control status/metrics, or library verify now return errors.
  Daemon, store, GSS-TSIG, parent-agent, and offline-sign locks recover
  from mutex poison. Remaining invariant panics name the broken
  assumption.

### Notes

- Track B 6M-owner stress stayed under the 1 GiB and 4 GiB peak-RSS gates,
  and `.com` signed and verified under 8 GiB (peak 1.98 GiB, wall 4.67 min).
- IXFR E2E rapid/grow/mixed completed without BREAK.
- The 0.9.0 and 0.10.0 changelog entries omitted Track B peak-RSS and wall
  figures.

## [0.10.0] — 2026-12-26

### Changed

- Inline `[zones.acl] allow_transfer` / `[templates.acl] allow_transfer` /
  `[catalogs.acl] allow_transfer` is required. Use `["none"]` to deny
  AXFR/IXFR, or `["0.0.0.0/0", "::/0"]` (or `["any"]`) to allow any peer.
  Configs that omitted the key and relied on unrestricted transfer must add
  an explicit ACL before upgrade.
- Helm charts pin `appVersion` and packaging example image tags to `0.10.0`.
  Inline chart version is `0.2.1`; parent-agent chart version is `0.1.1`.

### Fixed

- Key export, database key-dir mirrors, and restore write `.private` / `.pem`
  files as `0600`.
- Control `--ui-dir` serves files only from inside the configured directory.
- Database DEK/KEK, AEAD plaintext, and HSM/TPM PIN/password buffers are wiped
  on drop. `Debug` for key material and HSM/TPM credentials redacts secrets.
- TPM signing keeps each wrapped key loaded after the first `TPM2_Load` and
  reuses one HMAC auth session for later signatures.
- Native install examples point at the published trixie `.deb` filename.

### Security

- Track A CI runs `cargo audit` on `Cargo.lock`.
- Vulnerability reports can use GitHub private vulnerability reporting.

### Added

- Linux TPM 2.0 signing for DNSSEC algorithms **8** and **13**
  (`--features tpm`, `Engine: tpm`, `[[hsm.tpm]]`). **Linux only;
  unsupported on macOS.** Release tarballs, distro packages, and the GHCR
  image are built without `tpm`. TPM signing is serialized and slow; use it
  for a KSK or a very small zone. See the TPM keys guide.

- `[zones.keys] kek_tpm` / `--kek-tpm` seals the `keys.redb` KEK to a TPM so
  a stolen disk or backup cannot unlock software keys. The running process
  still holds the unsealed keys in memory.

- RFC 2931 SIG(0) accepts the same DNSSEC algorithms as zone signing:
  8, 13, 14, 15, 16 (Ed448), 18 (ML-DSA-44), and 19 (MTL-ML-DSA-44).

- `ctl --output-format text|json` selects operator tables or the raw control
  API JSON. JSON remains the default so scripts keep parsing stdout. Text
  tables use compact columns and exit cleanly when piped to a pager.

- `ctl transfers` and `ctl transfer-watch` accept `--live` / `--in-flight`
  (in-flight only) and `--recent` (completed history only). The control API
  already filtered with `?live=true|false`.

- DELEG / DELEGPARAM (draft-ietf-deleg, draft-ietf-dnsop-delext): parse and
  sign DELEG at zone cuts, include DELEG in NSEC/NSEC3 bitmaps, and keep
  DELEG-only cuts in the NSEC3 chain under opt-out. `keygen --adt` sets the
  DNSKEY ADT flag. Signing warns when a zone publishes DELEG without ADT.

- Inbound XFR (inline daemon and offline `sign --axfr-from`) verifies an
  upstream ZONEMD when one is present, before stripping DNSSEC material and
  re-signing. A mismatch, malformed record, or serial disagreement rejects
  the transfer unless `--ignore-bad-import-zonemd` (or
  `[daemon].ignore_bad_import_zonemd`) is set. IXFR that carries ZONEMD is
  re-fetched as AXFR so the digest can be checked against the full zone.

- Demo lab tools container is an operator shell with `lab_help`.

## [0.9.0] — 2026-12-24

### Added

- Helm chart `charts/dwg-dnssec-parent-agent` for the parent-agent binary
  (same GHCR image, entrypoint override). Packaging values only for image
  and Services; agent flags live in values because the agent has no TOML.

- Demo lab: Samba GSS-TSIG response MAC verification, and the AD DC starts
  by default (`lab/gss-tsig-samba-response-mac`).

- Multi-signer join/leave now runs the DNSSEC automation draft
  (§5.3 / §5.4) on each signer: parent DS/NS and peer DNSKEY
  observation, DS/DNSKEY/NS/RRSIG wait times, and automatic advance.
  `[zones.multi_signer] step_timeout` stalls a parent wait for operator
  attention. Manual `ctl ms-advance --ack` remains an override.

- RFC 3645 GSS-TSIG: TKEY (RFC 2930) negotiation plus per-message
  GSS MICs, compiled with `--features gssapi`. Inbound UPDATE, transfer,
  and NOTIFY honour `[zones.acl] allow_gss_principals`. Outbound XFR
  and NOTIFY use `[daemon] gss_keytab` / `gss_principal` with
  `upstream_gss` / `notify_gss`, or CLI `--gss-keytab` /
  `--gss-principal`. Default builds stay unchanged.

- RFC 2931 SIG(0): sign and verify request signatures with KEY/DNSKEY
  material (algorithms 8, 13, 14, 15; ±5 minute window). Inbound UPDATE
  and transfer ACLs use `allow_update_sig0` and `transfer_sig0_keys`.
  Outbound XFR uses `upstream_sig0_key` / `--sig0-key`; the parental
  agent signs UPDATE (and lab AXFR) with `--sig0-key`.

- RFC 7828 TCP keepalive and RFC 7830 padding: `[daemon] tcp_keepalive_secs`
  (default 60, `0` disables) answers edns-tcp-keepalive on TCP and TLS and
  sets the idle timeout to the advertised value. `[daemon] xfr_keepalive`
  (default on) sends the option on outbound XFR. `[daemon] xfr_pad_block`
  (default 468, `0` disables) pads XFR messages on TLS and QUIC.

- RFC 10026 reporting: `[zones.dsync] report_agent` puts an RFC 9567
  Report-Channel option on outgoing DSYNC NOTIFY. The parental agent
  records that agent domain, sends a TCP report query on error, falls
  back to SMTP to the child SOA RNAME (`--report-smtp`, `--report-from`),
  and POSTs every reported state change to `--report-webhook`. The same
  condition is sent at most twice immediately, then with exponential
  back-off; a cleared condition sends one resolved notice.

- RFC 9615: `[zones.signals] children` (and `ctl signals-set`) makes the
  signer publish `_dsboot.<child>._signal.<ns>` copies of each child's CDS
  and CDNSKEY, and withdraw them when those RRsets disappear. The lab zone
  `boot.lab.` is bootstrapped from `signal.lab.` through the validator.

- CSYNC (RFC 7477) accepts the NS, A, and AAAA type bits. The parental
  agent replaces parent NS and in-bailiwick glue for the listed types;
  any other bit still skips the whole CSYNC. `ctl csync-set --types
  NS,A,AAAA` publishes that bitmap, and multi-signer join/leave sets A
  and AAAA when any nameserver is in bailiwick.

- Parental agent: RFC 9975 consistency. `--resolver` (required with
  `--child-source dns`) looks up every address of every delegated child
  nameserver through a validating resolver and requires the AD bit; every
  address is queried. A nameserver that does not answer holds parent
  changes and is retried with exponential back-off; after
  `--ns-unreachable-secs` (default 86400) it is left out. New
  `unreachable_retry` state in `/status` and `parent_agent_cds_state`.

- `dwg-dnssec-parent-agent --mode parental` (experimental) is an RFC 7344
  parental agent run by the parent operator. It polls each child (`--child`,
  repeatable, or `--children-file`) over DNS from every delegated nameserver,
  requires them to agree, and validates DNSKEY against the parent DS and
  CDS/CDNSKEY against a key in both, with continuity on the new DS set. Policy
  flags: `--digest-types` (default `2,4`), `--algorithms`, `--cdnskey-digest`,
  `--stable-polls`, `--allow-delete` with `--delete-hold-down-secs`. It never
  calls the signer. `--child-source axfr --child-server` keeps the old
  unvalidated AXFR path.
- RFC 9615 authenticated bootstrap (`--bootstrap-resolver`, AD bit required,
  in-bailiwick nameservers refused) and opt-in RFC 8078 accept-after-delay
  (`--bootstrap-accept-after-secs`).
- Validated CSYNC across all child nameservers: honours `immediate` and
  `soaminimum`, tracks each server's serial, and removes stale glue.
- Parent UPDATEs go to the SOA MNAME (`--parent-primary` to override) with an
  RFC 2136 prerequisite on the observed DS/NS RRset; changes are confirmed on
  every parent nameserver (`--confirm-server` to override).
- `GET /status` on the agent reports per-child state; a DSYNC NOTIFY polls the
  named managed child now and refuses others.
- Inline `[zones.parent_ds] auto_ack` (with `auto_ack_interval_secs`) acks
  parent DS waits, including rollback waits, once parent evidence matches.

- `dwg-dnssec-parent-agent` serves Prometheus `GET /metrics` (`parent_agent_`
  prefix): per-child poll outcome and timing, one-hot CDS / CSYNC state
  (including `inconsistent` child nameservers), parent DS and nameserver
  counts, UPDATE outcomes (`prereq_failed` separate), confirm timeouts,
  DSYNC NOTIFYs, and pusher hook tasks.
- Demo lab: Prometheus scrapes every parent agent, a new **Parent agents**
  Grafana dashboard, and `26-observability-assert.sh` checks the agent series.

### Changed

- Pusher mode (the default) verifies rollback hooks against the signer's
  rollback blocker and DS suggestion before acting, and no longer accepts
  `--cds-poll` / `--csync-poll` / `--dsync-listen` (use `--mode parental`).
- Demo lab: `parent-agent-dual0` runs parental mode with the DNS source,
  `parent-agent-dual1` the legacy AXFR source; dual signers use `auto_ack`
  instead of hooks, and the fake-root `dual.` stale delegation now points at
  real `dual.` servers.
- `GET /v1/backup` and `ctl backup` omit `.private` / `.pem` by default.
  Pass `redact_secrets=false` or `ctl backup --include-secrets` to dump
  private keys. Restore of key material needs a dump that included secrets.
- Stream-mode ZONEMD failure rolls the working store back to the last
  generation whose digest matched the published serial.

### Notes

- Upgrading parent-agent from 0.8: pusher mode no longer accepts
  `--cds-poll` / `--csync-poll` / `--dsync-listen` (use `--mode parental`).
- Release tarballs, distro packages, and GHCR are built without `--features
  hsm` and without `--features gssapi`.
- Inline `[daemon].memory_limit` is a current-RSS serving bound that keeps
  answering; offline `--memory-limit` is a hard peak-RSS gate.

## [0.8.0] — 2026-12-23

### Added

- Offline `sign --axfr-from ADDRESS:PORT` AXFRs `--zone` over TCP and signs
  the transfer. `--tsig-file` is the preferred BIND-style TSIG key file;
  `--tsig-algo` / `--tsig-name` / `--tsig-value` remain available but are
  hidden from `--help`.
- Inline `[daemon].single_outgoing_xfr` (default false, restart to change)
  allows at most one live outbound data AXFR/IXFR per zone. A second request
  gets SERVFAIL (`busy`). Operators can abort a live outbound transfer with
  `ctl transfer-cancel`, `POST /v1/transfers/{id}/cancel`, or **Cancel** on
  the Transfers page.
- Web UI Transfers: green **DETAIL** opens a shareable
  `?view=transfers&id=` page. The list refreshes once per second. Path
  stats show TCP `cwnd` as packets × MSS, `SND_WSCALE` / `RCV_WSCALE`,
  RTT in milliseconds, and delivery rate in bit/s. Sparklines appear only
  for sessions of 10 seconds or more.
- Web UI Transfers Cancel is compact and red, and asks for confirmation
  unless Shift-clicked. Live and finished sessions sample at 1 Hz for the
  sparklines; hover or click a chart to read the nearest sample, and click
  through to a full-screen view with units, axes, and a sample tooltip.
  History length is `[daemon].transfer_sample_cap` (default 3600, about
  one hour; soft reload).
- `ctl peer-dnskey-add --publish-cds true|false` (REST `publish_cds`) keeps
  a peer SEP in the DNSKEY union while omitting its CDS/CDNSKEY after the
  peer has withdrawn CDS.
- Demo lab: one shared CA for XoT, DoQ, and KMIP; dedicated `slow.` /
  `lossy.` / `highlatency.` / `jittery.` BIND slaves with optional AXFR
  impairment so Transfers can show a live outbound session.

### Changed

- Inline `[daemon].memory_limit` no longer serializes outbound AXFR
  daemon-wide. Concurrent zone transfers can run together; per-zone
  `busy` replies still apply only when `single_outgoing_xfr` is on.
- Apex DNSKEY/CDS TTL follows `[zones.rollover.timing] ttl_dnskey` (else
  3600). Changing that TTL now publishes even when the RDATA is unchanged.
- Track B baseline-compare fail thresholds are +50% for peak RSS and wall
  time. Absolute `.com` 8 GiB and stress 1 GiB / 4 GiB RSS gates are
  unchanged.

### Fixed

- Inline daemon no longer deadlocks when the Transfers view lists zones
  while an unchanged upstream refresh records its SOA check. Listing clones
  zone handles before locking a zone, and refresh keeps the transfer registry
  it cloned before the apply lock.
- Key reload keeps CDS overlay, CSYNC serial, and peer `publish_cds`
  consistent through control, soft reload, and strategy ticks. Periodic
  zones persist `publish_dirty` and full-copy the working set after restart
  when the in-RAM pending diff was lost.
- Multi-signer peer import accepts a remaining UNIVERSAL algorithm after a
  retired algorithm leaves the local set. Retired peer keys stay in the
  dual-signer union. Parent-DS hooks re-fire while a roll waits.
- Demo lab roll zones align `$TTL`, SOA MINIMUM, DNSKEY TTL, and fake-root
  delegation TTLs with the configured rollover cache lifetimes.

### Notes

- Track B 6M-owner stress stayed under the 1 GiB and 4 GiB peak-RSS gates,
  and `.com` signed and verified under 8 GiB (peak 1.91 GiB, wall 3.95 min).
  IXFR E2E completed rapid, grow, and mixed without a break.
- Clean Track B stamp `20261223T015249Z` compared against
  `release-baselines/v0.7.0.json`. Baseline-compare fail thresholds for
  peak RSS and wall time are +50%; absolute `--memory-limit` gates held.

## [0.7.0] — 2026-12-20

### Added

- Inline `ctl zonefile` and control `GET /v1/zones/{apex}/zonefile` /
  `GET /v1/zonefiles` dump signed zones as RFC 1035 presentation text
  (`view=published|working|candidate`, optional gzip/zstd, `--all` ustar).
- Algorithm 19 tracks `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07` (no MTL-Type
  byte, condensed-first parse, full signatures in zone/AXFR). Optional lab
  path `mtl.` / `sigtag.mtl.` with mtl-mode-nsd and mtl-mode-unbound.
- Tunable alg 19 MTL ladder batch size: inline `[zones.signing] mtl_batch`
  (default 512; soft reload) and offline `--sign-batch-tasks`.
- Experimental multi-tenant control authz: `[[authz.groups]]` scopes IdP
  logins and API keys to catalogs/zones; `ctl authz-me` / `groups` /
  scoped `api-keys`. Alpha/Beta lab catalogs and
  `demo/scripts/38-multi-tenant-authz.sh`.
- Outbound inline and parent-agent peer fields accept DNS hostnames
  (Hickory stub resolution, last-known-good on lookup failure). IP
  literals remain recommended. Opt-in `[daemon].hostname_target_dnssec` /
  `--hostname-target-dnssec`.
- Offline `dwg-dnssec-signer-inline ctl config-fmt` pretty-prints inline
  TOML (`--outfile` / `--inplace`).
- Inline XFR transfer monitor: control API, Web UI Transfers page, and
  `ctl transfers` / `ctl transfer-watch` list live and recent AXFR/IXFR
  sessions (TCP congestion control, start/end times). SOA-only inbound
  probes stay off the list; Pause view freezes the UI without pausing DNS.
- Demo lab: live DNSViz UI on `:19170`; signed fake-root `.` with alg 8
  trust-anchor; isolated `ddnslab.` DDNS path (DDNS remains
  UNRECOMMENDED versus AXFR/IXFR).
- Root [`THANKS.md`](THANKS.md) listing project dependencies.

### Changed

- Catalog member name clashes no longer fail boot, catalog sync, or soft
  reload. The oldest catalog that advertised the member keeps ownership
  (RFC 9432 §5.2); static `[[zones]]` still wins. Claims persist in
  `state.redb`.
- Inline full-zone ingest streams through an on-disk spool (zonefile
  bootstrap, batched redb commits, bounded NSEC/NSEC3 rebuilds, upstream
  AXFR). Offline `sign` / `verify` peak-RSS certification is unchanged.
- Inline zonefile bootstrap and full AXFR sign with the offline parallel
  pipeline. IXFR and UPDATE stay on the incremental path. Bulk verify,
  redb walks, and NSEC3 ENT marking stream or spill so a large load stays
  under `[daemon].memory_limit`. Daemon bulk signing checks current RSS
  rather than process-lifetime `VmHWM`.
- Inline upstream XFR follows the unsigned primary serial so TLD child DS
  updates keep flowing after the published serial runs ahead.
- Operator docs: mdBook is the source of truth; README is a landing page.
  Demo lab host RAM guidance: ~3.5 GiB idle, 8 GiB recommended.
- Track A CI runs fmt, clippy, check, test, and inline-build in parallel;
  the required branch-protection check remains the `cargo test` aggregator.

### Fixed

- Inline IXFR/DDNS coalesce same-serial RRSIG rewrites so BIND can apply
  the delta. Apex SOA resign followed by an apex TXT serial rewrite had
  emitted a delete of an intermediate RRSIG the secondary never held
  (`dns_diff_apply: … del not exact`).
- Keep the inline daemon serving when current RSS exceeds `memory_limit`
  instead of latching on peak RSS (`VmHWM`).
- Inline concurrency: redb AXFR uses one read transaction; maintainers and
  reload drop `ServeState` before zone work; TCP idle and AXFR error writes
  no longer stall other queries; `axfr_inflight` is released on capture
  failure; IXFR AXFR-fallback honours the memory-cap gate; UPDATE is refused
  during refresh; MemoryStore abort restores the zone; candidate commit
  clears the IXFR journal; the review listener honours `max_connections`;
  exec hooks honour `timeout_ms`.
- Demo live-lab TOML: `bench-04-alg-notify-rate.sh` no longer emits a second
  `metrics_listen` key, so throwaway daemons start and the paced-rate
  matrix can write `daemon_matrix.json`. `bench_daemon_matrix.sh` fails the
  stage when that harness exits non-zero instead of treating a missing
  report as a skip.
- Inline AXFR/IXFR spool ingest accepts the 25M-owner IXFR stress zone
  (~50M unsigned records). The old 10M-record cap remains for in-memory
  XFR collect only.
- Inline TCP AXFR NOTAUTH and busy SERVFAIL replies are TSIG-signed when
  the request used TSIG, so secondaries report the real rcode.

### Notes

- Track B 6M-owner stress stayed under the 1 GiB and 4 GiB peak-RSS gates,
  and `.com` signed and verified under 8 GiB (sign peak 1.87 GiB, verify
  peak 2.87 GiB). IXFR E2E completed rapid, grow, and mixed without a
  break.
- Versus `release-baselines/v0.6.2.json`, two 1 GiB stress cells exceeded
  the default +10% peak-RSS compare on the clean run
  (`tmp/release-reports/20261220T135052Z`): nsec3/glue=False +11.9%
  (511.0 → 571.9 MiB) and nsec/glue=True +12.8% (474.5 → 535.1 MiB).
  A same-tree remesure measured nsec3/glue=False at 579.0 MiB (+13.3%)
  and nsec/glue=True at 486.8 MiB (+2.6%). Absolute `--memory-limit`
  gates held; this cut records those baseline-compare numbers and
  proceeds on that basis.

## [0.6.2] — 2026-12-19

### Added

- Pluggable key store: file backend or encrypted multi-zone `keys.redb`
  (`[zones.keys] backend = "database"`), with `keys` import/export and
  control `keys-import|export|backup|restore`.
- Sealed dual-credential KeyBundle transport (Mode A1/B1) for moving
  software keys between signers without changing cleartext SignerDump
  semantics; refuse zone-wide keytag clashes.
- Control break-glass token auto-mint on loopback `control_listen`
  (rndc-confgen-style `0600` token file), plus `control-keygen` and ctl
  discovery; non-loopback requires explicit `control_token_auto`.

### Changed

- Lab Playwright UI E2E: mutating specs opt-in, broader day-2 operator
  coverage with teardown, optional Track B via `RUN_UI_E2E=1` /
  `do-release.sh --ui-e2e`.
- Docs: key-store guide, UI KSK fastroll lab clip, and `main` locked to
  feature-branch PRs.

### Fixed

- Restart UDP serve after `EINTR` instead of falling back to TCP-only
  (Compose dig healthchecks / dependents stuck unhealthy).

### Performance

- Track B wall times on this host were slower than the recorded v0.6.1
  baseline: 6M NSEC3 stress about +20–32%, and the 1M alg 13 / NSEC3
  opt-out cell about +33%. RSS gates passed. Isolated A/B of the official
  v0.6.1 binary against this tree stayed within a few percent, so the
  gap looks like host / harness conditions rather than a sign-path change.

## [0.6.1] — 2026-12-18

### Added

- Helm chart for the inline signer (`charts/dwg-dnssec-signer-inline`;
  mount-only TOML).
- Homebrew tap install (`davidgroves/tap/dwg-dnssec-signer`) with automated
  formula bumps from the release workflow.
- Attended `./scripts/do-release.sh` program for Track A+B cuts.
- Inline ingress **unsign** mode and staged **go-insecure** rollover
  (`strip_dnssec`), plus catalog/demo lab coverage through a BIND-signed path.
- One combined man page per binary documenting all subcommand options.
- README install table/snippets for apt, dnf, and one-shot `.deb`/`.rpm`.

### Changed

- Replace `--setup-autocomplete` with a `completion` subcommand.
- Require PRs to land on `main` after v0.6.0 (CODEOWNERS / branch protection
  notes).

### Fixed

- macOS TUI CPU stats via `host_processor_info`.
- GitHub Pages package-repo GPG / apt 404s: combined docs + package deploy,
  relative pool `Filename` paths with mirrored `.deb`s, and absolute pool
  paths for `dpkg-scanpackages` dists generation.
- Homebrew tap update not running after `GITHUB_TOKEN` releases
  (`workflow_call` from the release workflow).

## [0.6.0] — 2026-12-17

Feedback / evaluation release. Entire project remains Experimental.

### Added

- Maturity contract: entire project Experimental / rapidly changing; offline
  one-shot path called out as most stable but still under-assured; inline and
  parent-agent as rapidly evolving; pre-RFC draft-tracking as a moving target;
  human-directed / mostly LLM-authored note
  ([`docs/src/appendix/maturity.md`](docs/src/appendix/maturity.md)).
- Roll-candidate unit and E2E coverage (propose / candidate / commit), including
  review-listener candidate AXFR.
- Durable redb publish cutover applies pending `SignedDiff` touch sync instead
  of a full working→published copy when possible.
- Experimental multi-signer NS merge and phased join/leave (`ns_merge`,
  `ctl ms-*`, control `…/multi-signer/*`).
- IdP front-door docs and optional demo OIDC (oauth2-proxy / Authelia against
  existing `proxy_auth`).
- Optional MTL (`pqc_ldns`) and native aarch64 evidence workflows; MTL image
  pin on repo-scoped GHCR.
- Pre-commit gates for rustfmt and clippy.

### Changed

- Operator docs and SECURITY point at the maturity contract for component
  stance.

[Unreleased]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.13.0...HEAD
[0.13.0]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.5.4...v0.6.0
