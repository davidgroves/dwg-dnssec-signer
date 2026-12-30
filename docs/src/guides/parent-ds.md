# Parent DS and parent-agent

KSK/CSK (and algorithm) rolls that need a parent DS change emit hooks:

- `rollover.parent_ds_needed`
- `rollover.parent_ds_remove_needed`

Configure under `[hooks]` / `[[hooks.endpoints]]` (HTTP + optional HMAC
`X-DWG-Signature`). Status JSON includes a `waiting_on_parent` block with the
exact ack command.

**HTTP 200 from a hook is not an ack.** Acknowledge with:

```bash
dwg-dnssec-signer-inline ctl rollover-ack \
  --zone example.com. --kind parent_ds_seen
# later: --kind parent_ds_remove_seen
```

## `dwg-dnssec-parent-agent`

Companion binary (Experimental) with two separate modes. Ship it from the
same release tarball / GHCR image (`--entrypoint dwg-dnssec-parent-agent`).
Kubernetes: [`charts/dwg-dnssec-parent-agent`](https://github.com/davidgroves/dwg-dnssec-signer/tree/main/charts/dwg-dnssec-parent-agent).

### Upgrading from 0.8

Pusher mode (the default) **no longer accepts** `--cds-poll`, `--csync-poll`,
or `--dsync-listen`. Those flags belong to `--mode parental`. A 0.8 pusher
unit that polled CDS/CSYNC must switch to parental mode (and typically
`[zones.parent_ds] auto_ack = true` on the signer) or drop the poll flags
and keep hook-driven pusher behaviour.

| Mode | Run by | Input | Talks to the signer |
|------|--------|-------|---------------------|
| `--mode pusher` (default) | child operator | signer rollover hooks | yes: verifies each hook against the signer's DS suggestion, then acks |
| `--mode parental` | parent operator | child CDS/CDNSKEY/CSYNC over DNS | never |

Both modes send RFC 2136 UPDATEs to the parent zone's SOA MNAME (override
with `--parent-primary`; falls back to `--parent`), with a prerequisite that
the DS (or NS) RRset is still exactly what was observed, so a concurrent
change makes the UPDATE fail (YXRRSET/NXRRSET) instead of clobbering it. A
change counts as confirmed only once every parent nameserver (`--confirm-server`,
default: the parent zone's NS set) answers authoritatively with it.

### Pusher mode

Signer `[hooks]` POST to `/hook`; the agent re-reads the rollover's DS
suggestion from the signer control API and refuses hooks that disagree
(rollback hooks must match the signer's rollback blocker). After UPDATE and
confirmation it acks the roll. Recipe:
[Parent DS agent example](../examples/parent-agent.md). Lab:
`demo/scripts/08-parent-ksk-roll.sh`.

### Parental mode (RFC 7344 / 8078 / 9615 / 7477)

Polls each child (`--child`, repeatable, or `--children-file`) and acts only
on validated data:

- **Every delegated nameserver.** The default `--child-source dns` reads the
  delegation from the parent, then queries each child nameserver
  authoritatively. All must serve the same DNSKEY / CDS / CDNSKEY / CSYNC;
  any disagreement refuses the change (RFC 7344 §6.1).
- **Validated nameserver addresses (RFC 9975).** Every address of every
  delegated nameserver is looked up through `--resolver` (repeatable), and
  the answer must carry the AD bit; parent glue is only a hint. Every
  address is queried. A nameserver that does not answer holds all parent
  changes while it is retried with exponential back-off (5, 10, 20, 40 …
  minutes, from `--ns-retry-base-secs`); after `--ns-unreachable-secs`
  (default 86400) it is left out of the consistency check. The child shows
  `unreachable_retry` in `/status` and metrics meanwhile.
- **Validation.** The child DNSKEY RRset must be signed by a key matching the
  current parent DS, and CDS/CDNSKEY by a key in both (RFC 7344 §4.1).
  The new DS set must keep a DNSKEY signer on every server (continuity).
- **Policy.** `--digest-types` (default `2,4`), `--algorithms`,
  `--cdnskey-digest` (DS from CDNSKEY-only children), and `--stable-polls`
  identical polls before acting (default 2).
- **Delete** (CDS `0 0 0 00`): ignored unless `--allow-delete`, then held
  for `--delete-hold-down-secs` (default 3600).
- **Bootstrap** of an insecure child: RFC 9615 signals at
  `_dsboot.<child>._signal.<ns>` through `--bootstrap-resolver` (answers
  need the AD bit; in-bailiwick nameservers are refused), or opt-in RFC 8078
  §3.3 `--bootstrap-accept-after-secs`. Off by default. The child operator's
  signer publishes those copies when `[zones.signals] children` lists the
  child (`ctl signals-set`). Copies are withdrawn when the child's CDS and
  CDNSKEY disappear. Lab: `demo/scripts/35-dsboot-bootstrap.sh`.
- **CSYNC** (RFC 7477): honours `immediate` / `soaminimum`. The bitmap may
  list NS, A, and AAAA; any other type skips the whole CSYNC. NS replaces the
  parent NS set. A and AAAA replace glue of that type for in-bailiwick
  nameservers. NS alone still copies both glue types. A new in-bailiwick NS
  without an address is refused, and glue for names that left the NS set is
  removed. Each server's SOA serial is tracked so one CSYNC is applied once.

`GET /status` returns one JSON entry per child (servers, parent DS, last CDS
and CSYNC outcome, last error).

`GET /metrics` (both modes, same listener) is a Prometheus scrape with the
`parent_agent_` prefix:

| Series | Labels | Meaning |
|--------|--------|---------|
| `info` | `mode`, `source`, `parent_zone`, `version` | Always 1 |
| `children` | — | Managed child zones |
| `polls_total` | `child`, `outcome` | Polls (`ok` / `error`) |
| `poll_duration_seconds` | `child` | Histogram of one poll |
| `last_poll_timestamp_seconds`, `last_change_timestamp_seconds` | `child` | Unix times of the last poll / last parent change |
| `child_servers`, `parent_ds_records` | `child` | Nameservers read; DS records at the parent |
| `cds_state` | `child`, `state` | One-hot: `in_sync`, `no_signal`, `pending`, `changed`, `rejected`, `inconsistent`, `delete_ignored`, `bootstrap_disabled`, `bootstrap_rejected`, `error`, `other` |
| `csync_state` | `child`, `state` | One-hot: `applied`, `in_sync`, `already_processed`, `no_csync`, `skipped`, `error`, `other` |
| `updates_total` | `child`, `rrtype`, `outcome` | UPDATEs (`ok` / `prereq_failed` / `error`) |
| `confirms_total` | `child`, `outcome` | Parent-NS confirmations (`ok` / `timeout`) |
| `dsync_notify_total` | `kind`, `outcome` | NOTIFY(CDS/CSYNC) (`accepted` / `refused`) |
| `hook_tasks_total` | `child`, `action`, `outcome` | Pusher hook tasks (`acked` / `failed`) |

Like the signer's `metrics_listen`, the scrape is unauthenticated; keep the
listener on a management network. The demo lab scrapes every agent and
provisions a **Parent agents** Grafana dashboard. `--child-source axfr --child-server` keeps
the old unvalidated TSIG AXFR path for closed labs (it may use `--signer-url`
for Model 2 owned tags).

Because a parental agent never acks the signer, set `auto_ack = true` under
`[zones.parent_ds]` on the signer: once the parent evidence check passes it
acks the DS wait itself (probing every `auto_ack_interval_secs`, default 10).

```toml
[zones.parent_ds]
servers = ["192.0.2.53:53"]
parent_zone = "example."
require_parent_evidence = true
auto_ack = true
```

## Evidence gating

`[zones.parent_ds]` can require content evidence from listed (or discovered)
servers and a DS TTL soak before ack is accepted. Optional validating
recursive check via `validation = "not_bogus"`. This is not a full internet
vantage check. `servers` / `bootstrap` / `resolvers` accept DNS names with a
warning; IP addresses are recommended
([Hostname DNS targets](hostname-targets.md)).

## Generalized NOTIFY (RFC 9859 / DSYNC)

Child-side nudge after apex CDS/CDNSKEY/CSYNC changes:

```toml
[zones.dsync]
notify = true
parent_zone = "example."
resolvers = ["192.0.2.53:53"]   # query DSYNC / resolve targets
# endpoints = ["203.0.113.9:5359"]  # optional static skip of discovery
# delay_ms = 2000                  # wait for a consistent public view
# report_agent = "errors.ns.example."  # RFC 9567 Report-Channel on the NOTIFY
```

Discovery follows RFC 9859 §4.1 (`label._dsync.…` → child-specific under
`parent_zone` → `_dsync.parent`). Scheme **NOTIFY** (1) only.

Parent-agent side (parental mode):

```bash
dwg-dnssec-parent-agent --mode parental ... --dsync-listen 127.0.0.1:5359
```

A NOTIFY for a managed child polls that child now; NOTIFYs for other zones
are refused. Validation and UPDATE checks are unchanged.

RFC 10026 reporting (parental mode): if the NOTIFY carried a Report-Channel
whose agent domain is equal to or under a delegated child NS, an error
sends an RFC 9567 TXT report query over TCP (via `--resolver`, else
`--parent`). Without an agent domain, `--report-smtp HOST:PORT` and
`--report-from` mail the child SOA RNAME. `--report-webhook URL` receives
a JSON POST for every reported state change. Bootstrap, DS removal,
rejected or inconsistent updates, and a child whose DNSKEY set no longer
matches the parent DS are reported. The same condition goes out at most
twice immediately, then with exponential back-off; a cleared condition
sends one resolved notice. Routine automatic DS updates go to the webhook
only.

**Demo lab:** `dual-signer0/1` enable `[zones.dsync]` (static endpoints to both
`parent-agent-dual*` on `:5359`; dual0 is a DNS-source parental agent, dual1
the legacy AXFR source) and set `report_agent = "errors.ns0.dual."`.
`parent-agent-dual0` sends reports to compose `report-sink`
(`--report-webhook` / `--report-smtp`). Fake-root publishes `dual._dsync` /
`*._dsync` (seeded by `00-bootstrap.sh`). Exercise DSYNC with
`./demo/scripts/33-dsync-notify.sh` and reporting with
`./demo/scripts/49-parent-report.sh`.
