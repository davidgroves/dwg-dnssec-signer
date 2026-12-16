# Introduction

`dwg-dnssec-signer` is a DNSSEC zone signer for large text master files. It
signs from scratch under an explicit peak-RSS limit (`--memory-limit`), strips
existing RRSIG / NSEC / NSEC3 / NSEC3PARAM, and re-signs.

This book is the operator manual. The GitHub README is a short landing page;
contributor build/test notes live in `DEVELOPMENT.md` and `RELEASE.md`.

## Two products in one tree

| Binary | Role | Status |
|--------|------|--------|
| `dwg-dnssec-signer` | Offline bulk sign / verify / keygen / rollover CLI | Supported path |
| `dwg-dnssec-signer-inline` | Incremental multi-zone daemon (AXFR/IXFR, UPDATE, catalogs, control UI) | **Experimental** |
| `dwg-dnssec-parent-agent` | Companion for parent DS publish + ack during KSK/CSK rolls | **Experimental** |

Default install paths (cargo, release tarball, GHCR) ship all three. The
container image entrypoint is the **offline** signer; override it for inline.

## When to use which

- **Offline** — TLD-scale or any from-scratch resign under a hard RSS gate
  (headline: NSEC3 with opt-out, algorithm 13, `--memory-limit 8G` for `.com`).
- **Inline** — small/medium zones with continuous ingest (UPDATE, upstream
  XFR, catalog membership). It does not replace offline for bulk TLD work.

## Maturity

The project is **not expected for production use** at present. See
[Security](appendix/security.md). Docs are still structured as production-shaped
runbooks so the layout does not need a rewrite later.

## How this book is organized

- **Tutorials** — end-to-end first runs.
- **Install / Deploy / Operate / Configure** — task-oriented how-tos.
- **Reference** — flags, TOML keys, `ctl`, metrics (OpenAPI remains authoritative for REST shapes).
- **Guides** — deeper topics (catalogs, rollover, HSM, …).
- **Appendix** — concepts, standards, limits.

Authoritative working config examples stay in `examples/` (especially
`examples/inline-multizone.toml`). Live control API docs are at `/docs`,
`/redoc`, and `/openapi.json` on a running daemon.
