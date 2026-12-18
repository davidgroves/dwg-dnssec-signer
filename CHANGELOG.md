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

[Unreleased]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.6.1...HEAD
[0.6.1]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/davidgroves/dwg-dnssec-signer/compare/v0.5.4...v0.6.0
