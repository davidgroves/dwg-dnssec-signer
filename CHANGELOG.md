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

[Unreleased]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.5.4...v0.6.0
