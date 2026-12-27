# Thanks

`dwg-dnssec-signer` depends on the software projects listed below. This is
the runtime, library, tooling, and interop work the tree actually uses.
Transitive crates in `Cargo.lock` are omitted unless a pin is called out
in project docs.

Licences for Rust crates follow those projects’ own terms. This repository
is dual-licensed MIT OR Apache-2.0.

## Cryptography

| Project | Why we depend on it |
|---------|---------------------|
| [aws-lc-rs](https://github.com/aws/aws-lc-rs) (AWS-LC) | DNSSEC algorithms 8, 13, 14, 15, and 18; ML-DSA-44 for alg 19; rustls/QUIC/ACME crypto provider; key-store wrap, RNG, and token hashing. |
| [ed448-goldilocks](https://crates.io/crates/ed448-goldilocks) | Algorithm 16 (Ed448) signing and verification. Pinned at `=0.14.0-pre.15`; project docs also note the transitive `keccak` crate and the Rust 1.100 floor. |
| [cshake](https://crates.io/crates/cshake) | cSHAKE128 leaf and internal hashing for MTL-ML-DSA-44 (alg 19). |
| [cryptoki](https://crates.io/crates/cryptoki) | Optional PKCS#11 HSM backend (`hsm-pkcs11` / `hsm`). |
| [kmip-protocol](https://crates.io/crates/kmip-protocol) | Optional KMIP HSM backend (`hsm-kmip` / `hsm`), TLS via rustls and aws-lc-rs. |
| [tss-esapi](https://crates.io/crates/tss-esapi) | Optional native TPM 2.0 backend (`tpm`, Linux only) against the system TSS (`libtss2-esys`). |

## DNS, parse, sort, and signing pipeline

| Project | Why we depend on it |
|---------|---------------------|
| [rayon](https://github.com/rayon-rs/rayon) | Parallel parse, sort, sign, verify, and digest work. |
| [crossbeam-channel](https://github.com/crossbeam-rs/crossbeam) | Bounded producer/consumer queues in the offline pipeline. |
| [lz4_flex](https://crates.io/crates/lz4_flex) | Compressed frames on spilled sort runs. |
| [memchr](https://github.com/BurntSushi/memchr) | Fast scans in the zone parser and name helpers. |
| [base64](https://crates.io/crates/base64) / [hex](https://crates.io/crates/hex) | Presentation codecs for keys, hashes, and similar text. |
| [regex](https://github.com/rust-lang/regex) | Apex TXT serial substitution. |
| [flate2](https://crates.io/crates/flate2), [zstd](https://crates.io/crates/zstd), [tar](https://crates.io/crates/tar) | Gzip / zstd / tar streaming for zonefile dumps. |
| [time](https://github.com/time-rs/time) | Clocks, RRSIG validity, serial policies, and RFC 3339 event timestamps. |

## Inline daemon: storage, config, and TLS

| Project | Why we depend on it |
|---------|---------------------|
| [redb](https://github.com/cberner/redb) | Durable inline zone store, live state, control data, and optional `keys.redb`. |
| [serde](https://serde.rs/), [serde_json](https://github.com/serde-rs/json), [toml](https://github.com/toml-rs/toml) | Inline TOML config, control API payloads, and JSON wide events. |
| [rustls](https://github.com/rustls/rustls), [rustls-pemfile](https://github.com/rustls/pemfile), [webpki-roots](https://github.com/rustls/webpki-roots) | XFR-over-TLS, outbound NOTIFY/XFR TLS, and trust roots (aws-lc-rs provider). |
| [quinn](https://github.com/quinn-rs/quinn) | DNS-over-QUIC / XoQ inbound for the inline daemon. |
| [instant-acme](https://github.com/instant-acme/instant-acme) | Optional ACME HTTP-01 issuance for daemon TLS certificates. |
| [rcgen](https://github.com/rustls/rcgen) | Certificate generation used with ACME and test TLS material. |
| [x509-parser](https://github.com/rusticata/x509-parser) | Parsing daemon certificates (SANs and related fields). |

## Inline control plane and HTTP

The DNS serve loop stays mostly synchronous. Tokio/axum run as a dedicated
control-plane island.

| Project | Why we depend on it |
|---------|---------------------|
| [axum](https://github.com/tokio-rs/axum), [tokio](https://tokio.rs/), [tower](https://github.com/tower-rs/tower) | Control REST API (`control_listen`). |
| [utoipa](https://github.com/juhaku/utoipa), [utoipa-swagger-ui](https://github.com/juhaku/utoipa), [utoipa-redoc](https://github.com/juhaku/utoipa) | OpenAPI document plus `/docs` and `/redoc`. |
| [futures-util](https://github.com/rust-lang/futures-rs) | SSE / streaming control responses (for example rollover progress). |
| [ureq](https://github.com/algesten/ureq) | `ctl` HTTP client, OTLP/HTTP log export, parent-agent and hook HTTP. |

## Observability and progress UI

| Project | Why we depend on it |
|---------|---------------------|
| [prometheus](https://github.com/tikv/rust-prometheus) | Inline metrics registry and text exposition. |
| [ratatui](https://ratatui.rs/), [crossterm](https://github.com/crossterm-rs/crossterm) | Optional offline `--tui` progress dashboard. |

## Command line, embedding, and OS

| Project | Why we depend on it |
|---------|---------------------|
| [clap](https://github.com/clap-rs/clap), [clap_complete](https://github.com/clap-rs/clap) | CLI for the offline signer, inline daemon, parent-agent, and shell completions. |
| [clap_mangen](https://github.com/clap-rs/clap) | Man-page generation for release packages (`examples/generate_pkg_assets.rs`). |
| [rust-embed](https://github.com/pyrossh/rust-embed) | Embeds `ui/dist/` in the inline binary. |
| [Alpine.js](https://alpinejs.dev/) | Embedded control Web UI. Alpine 3.14.8 is vendored at `ui/dist/assets/alpine.min.js` (MIT; see `ui/dist/assets/alpine.LICENSE.md`). |
| [anyhow](https://github.com/dtolnay/anyhow) | Application-level error context across binaries and libraries. |
| [tempfile](https://github.com/Stebalien/tempfile) | Temporary key and test directories. |
| [rustix](https://github.com/bytecodealliance/rustix) | Direct I/O flags, `pread`/`pwrite`, and related Unix file/process calls. |
| [libc](https://github.com/rust-lang/libc) | Unix signal handling for the inline daemon. |
| [tikv-jemallocator](https://github.com/tikv/jemallocator) | Linux global allocator for RSS-sensitive builds. |

## Tests, docs, and packaging tools

| Project | Why we depend on it |
|---------|---------------------|
| [proptest](https://github.com/proptest-rs/proptest) | Property tests (including RFC / draft vectors). |
| [criterion](https://github.com/bheisler/criterion.rs) | Parse, sort, and SHA-1 benches. |
| [assert_cmd](https://github.com/assert-rs/assert_cmd) | CLI integration tests. |
| [sha1](https://crates.io/crates/sha1) | Dev oracle for SHA-1 paths. |
| [mdBook](https://github.com/rust-lang/mdBook) | Operator documentation book (`docs/`, GitHub Pages). |
| [Playwright](https://playwright.dev/) | Lab-only browser E2E for the control UI (`ui/`). |
| [pre-commit](https://pre-commit.com/) | Optional local `cargo fmt` / `clippy` hooks. |
| [cargo-deb](https://github.com/kornelski/cargo-deb), [cargo-generate-rpm](https://github.com/cat-in-136/cargo-generate-rpm) | `.deb` / `.rpm` assets on tagged releases. |
| [Rust](https://www.rust-lang.org/), Cargo, crates.io | Language, build, lockfile, and crate publish (Trusted Publishing). |
| [Helm](https://helm.sh/) | In-tree charts for the inline daemon and parent-agent. |

## Independent DNS, HSM, and lab software

| Project | Why we depend on it |
|---------|---------------------|
| [ISC BIND](https://www.isc.org/bind/) (`dnssec-verify`, `named-checkzone`, `dig`, `nsupdate`, `delv`; `internetsystemsconsortium/bind9:9.21`) | Independent zone verify, demo primary / distribution / validator, and container interop. Alg 18 needs BIND ≥ 9.21.28. |
| [NLnet Labs ldns](https://www.nlnetlabs.nl/projects/ldns/) (`ldns-verify-zone`) | Second independent signature and denial check. |
| [CZ.NIC Knot DNS](https://www.knot-dns.cz/) (`cznic/knot:3.6`) | Demo XoT / DoQ secondaries, DDNS sink, and system-test peers. |
| [NSD](https://www.nlnetlabs.nl/projects/nsd/overview/) | System-test peer; Verisign `mtl-mode-nsd` for alg 19. |
| [Unbound](https://nlnetlabs.nl/projects/unbound/about/) | Demo validator path; Verisign `mtl-mode-unbound` for alg 19 SigTag. |
| [dnspython](https://www.dnspython.org/) | Optional ZONEMD check; sampled RRSIG checks on `.com`; DNSViz helper. |
| [DNSViz](https://dnsviz.net/) | Demo lab authentication graph (`demo/Dockerfile.dnsviz`). |
| [Graphviz](https://graphviz.org/) | Graph layout inside the DNSViz lab image. |
| [Verisign MTL / pqc_ldns / mtl-mode images](https://github.com/verisign/MTL) | Independent alg 19 verify (`pqc_ldns`) and optional demo NSD/Unbound profile. See `scripts/interop/verisign/`. |
| [SoftHSM](https://www.opendnssec.org/softhsm/) | PKCS#11 token for demo and system-test HSM smoke. |
| [swtpm](https://github.com/stefanberger/swtpm) | Lab TPM emulator for zone `tpm.` and swtpm integration tests (Linux only). |
| [Cosmian KMS](https://github.com/Cosmian/kms) (`ghcr.io/cosmian/kms`) | Demo KMIP server. |
| [Grafana otel-lgtm](https://github.com/grafana/docker-otel-lgtm) | Demo metrics / logs / OTLP stack. |
| [Caddy](https://caddyserver.com/) | Demo `ui-proxy` in front of the control UI. |
| [oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/) | Optional demo OIDC front for the control plane. |
| [entra-emulator](https://github.com/calvinchengx/entra-emulator) | Lab IdP for the optional compose `auth` profile. |
| [Docker](https://www.docker.com/) / Compose, Podman | Demo lab, BIND container tests, package builds, GHCR images. |
| [nektos/act](https://nektosact.com) | Local runner for `integration-tests/system-tests.yml` (`./act-wrapper`). |
| [Debian](https://www.debian.org/) (`sid` / experimental) | System-test image: BIND 9.21 from experimental; Knot, NSD, ldns, SoftHSM from sid/trixie packages. |

## CI, distribution, and hosting

| Project | Why we depend on it |
|---------|---------------------|
| [GitHub](https://github.com/) and [GitHub Actions](https://github.com/features/actions) | Source hosting, CI (`ci.yml`), docs, packages, and release workflows. |
| [dtolnay/rust-toolchain](https://github.com/dtolnay/rust-toolchain) | CI toolchain install. |
| [GitHub Container Registry](https://ghcr.io/) | Published container images. |
| [GitHub Pages](https://pages.github.com/) | mdBook site plus signed apt/dnf indexes. |
| [Homebrew](https://brew.sh/) and [`davidgroves/homebrew-tap`](https://github.com/davidgroves/homebrew-tap) | macOS aarch64 install path. |

## Standards

DNSSEC, transfer, catalog, and related behaviour follow IETF RFCs and
Internet-Drafts (see [`STANDARDS.md`](STANDARDS.md)). Those documents are
specifications. This file thanks the software that implements or tests
against them.
