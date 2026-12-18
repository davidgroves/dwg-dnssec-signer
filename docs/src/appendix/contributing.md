# Contributing

This book is the operator documentation. Build, test, layout, and release
gates live in the repository:

- [`DEVELOPMENT.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/DEVELOPMENT.md)
  — build, tests, PR process on `main`, layout
- [`RELEASE.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/RELEASE.md)
  — Track A/B gates and how to cut a release

`main` is PR-driven as of **v0.6.0**. Branch protection, the Track A
`cargo test` aggregator, and CODEOWNERS routing:
[DEVELOPMENT.md](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/DEVELOPMENT.md)
§ Pull requests on `main`.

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
