# Conventions

This reference follows BIND ARM man-page and configuration-reference habits:
each command has a **Synopsis**, **Description**, **Options**, and
**Examples**; each TOML section lists every key with type, default, and
meaning.

## Typography

| Form | Meaning |
|------|---------|
| `` `dwg-dnssec-signer sign` `` | Literal command or subcommand |
| `` `--memory-limit` `` | Long option (CLI) |
| `` `-o` `` | Short option |
| `` `<ZONE>` `` | Required placeholder |
| `` `[OPTIONS]` `` | Optional flags |
| `` `signing.publish_mode` `` | TOML key (dotted path under its section) |
| `` `[[zones]]` `` | Array-of-tables section (may appear more than once) |
| `` `[daemon]` `` | Single table (at most once at that location) |

## Values and units

- **Memory:** `512M`, `8G`, or `auto` (≈ half of RAM; cgroup-aware on Linux).
- **Durations / times:** absolute `YYYYMMDDHHMMSS` or Unix seconds; relative
  forms such as `now`, `now-1h`, `+30d`, `7d`, `1h`, `2d`, `1w` where the
  option accepts them. Leading `-` is allowed on relative CLI times that clap
  would otherwise treat as a flag.
- **TTL tokens** (offline `sign`): `negative`, `soa`, `soa-minimum`, `key`,
  `dnskey`, `nsec`, or a numeric / duration value (`300`, `5m`, `1h`).
- **Zone apexes:** prefer a trailing dot (`com.`, `example.`). Most parsers
  accept either form and normalize.
- **Paths:** relative paths in TOML are resolved against the config file’s
  directory unless absolute.

## Exit status

| Code | Typical cause |
|------|----------------|
| `0` | Success |
| `1` | Runtime / operational failure (`anyhow` error, HTTP ≥ 400 from `ctl`) |
| `2` | Clap usage / argument parse error |

## Collapsibles and CLI / docs sync

Long secondary examples sit in HTML `<details><summary>…</summary>` blocks so
the page stays scannable.

**Clap owns identity** (flag names, types, defaults, short help). **ARM pages
own narrative** (Description, Examples, interactions). Option tables are
generated inventories included into the book; optional longer flag notes live
in [fragments](fragments/README.md) and are merged into those inventories
without appearing in `--help`.

Regenerate and check:

```bash
./scripts/docs_generate_reference.sh
./scripts/docs_generate_reference.sh --check
```

Raw `--help` dumps and inventory index: [Generated help](generated/README.md).

## REST API

The control plane’s request and response shapes are documented by the running
daemon (`/docs`, `/redoc`, `/openapi.json`). This book documents the
`ctl` client and TOML/CLI surfaces only — not OpenAPI schemas.
