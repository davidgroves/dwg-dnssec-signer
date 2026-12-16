# Contributing

This book is operator documentation. Build, test, layout, and release gates
live in the repository:

- [`DEVELOPMENT.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/DEVELOPMENT.md)
- [`RELEASE.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/RELEASE.md)

To preview the book locally:

```bash
# mdbook on PATH (cargo install mdbook --locked)
mdbook build
mdbook serve
```

CI builds the book on every PR/push and publishes GitHub Pages from `main`.
Refresh generated CLI help with `./scripts/docs_generate_reference.sh`.
