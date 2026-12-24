# Introduction

`dwg-dnssec-signer` is a DNSSEC zone signer for large text master files. It
signs from scratch under an explicit peak-RSS limit (`--memory-limit`), strips
existing RRSIG / NSEC / NSEC3 / NSEC3PARAM, and re-signs.

**This book is the operator source of truth** (tutorials through deploy,
operate, reference, and guides). The GitHub README is a short landing page
(install teaser, quick start, map into this book). Contributor build/test
layout and release gates live in `DEVELOPMENT.md` and `RELEASE.md`.

## Three binaries in one tree

| Binary | Role | Status |
|--------|------|--------|
| `dwg-dnssec-signer` | Offline bulk sign / verify / keygen / rollover CLI | **Experimental** (most stable; still under-assured) |
| `dwg-dnssec-signer-inline` | Incremental multi-zone daemon (AXFR/IXFR, UPDATE, catalogs, control UI) | **Experimental** (rapidly evolving) |
| `dwg-dnssec-parent-agent` | Parent DS agent: pusher (signer hooks + ack) or parental (RFC 7344 poll, no signer contact) | **Experimental** (rapidly evolving) |

Default install paths (cargo, release tarball, GHCR) ship all three. The
container image entrypoint is the **offline** signer; override it for inline.
See also [Offline vs inline](appendix/offline-vs-inline.md).

## When to use which

- **Offline** — TLD-scale or any from-scratch resign under a hard RSS gate
  (headline: NSEC3 with opt-out, algorithm 13, `--memory-limit 8G` for `.com`).
- **Inline** — small/medium zones with continuous ingest (upstream AXFR/IXFR,
  catalog membership; RFC 2136 UPDATE is present but **UNRECOMMENDED** versus
  XFR). It does not replace offline for bulk TLD work.

## Maturity

The entire project is Experimental and not for production use. Full contract:
[Maturity](appendix/maturity.md). Also [Security](appendix/security.md).

## How this book is organized

- **Tutorials** — end-to-end first runs.
- **Examples** — copy-paste setups (multi-signer, catalogs, HSM, XoT, …).
  Start at [Examples](examples/index.md).
- **Install / Deploy / Operate / Configure** — task-oriented how-tos.
- **Reference** — ARM-style command and config pages (every flag / key,
  defaults, examples). Start with [Conventions](reference/conventions.md).
  OpenAPI on a running daemon remains authoritative for REST shapes.
- **Guides** — deeper topics (catalogs, rollover, HSM, …).
- **Appendix** — maturity, concepts, standards, limits.

Authoritative working config examples stay in `examples/` (especially
`examples/inline-multizone.toml`). Live control API docs are at `/docs`,
`/redoc`, and `/openapi.json` on a running daemon.
