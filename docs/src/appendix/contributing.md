# Contributing

This book and the repository README are both first-class operator
documentation. Build, test, layout, and release gates live in:

- [`DEVELOPMENT.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/DEVELOPMENT.md)
- [`RELEASE.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/RELEASE.md)

## Pull requests on `main`

As of **v0.6.0**, `main` is PR-driven: push a branch and open a pull
request; do not push commits straight to `main`. Branch protection
requires a green Track A CI check (`cargo test`, the aggregator over the
parallel `ci.yml` jobs) before merge. Path
owners for review routing live in
[`.github/CODEOWNERS`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/.github/CODEOWNERS)
(`src/`, `scripts/`, `.github/workflows/`).

To preview the book locally:

```bash
# mdbook on PATH (cargo install mdbook --locked)
mdbook build
mdbook serve
```

CI builds the book on every PR/push and publishes GitHub Pages from `main`.
Refresh clap inventories and optional `--help` dumps with
`./scripts/docs_generate_reference.sh`. CI runs
`./scripts/docs_generate_reference.sh --check` on docs changes.
