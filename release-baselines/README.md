# Release performance baselines

Committed `perf-baseline.json` snapshots from green tagged-release (Track B)
runs. Used by:

```bash
./scripts/release_performance_report.sh --run-gates --run-perf-matrix --baseline previous
# or: --baseline v0.5.3
```

`--baseline previous` picks the highest semver `v*.json` in this directory
(not mtime). The report’s `summary.md` also lists all committed baselines as a
history table next to the current run.

## Schema

- **schema 1:** `.com`, stress, optional inline/ixfr snapshots.
- **schema 2:** adds `offline_matrix[]`, `daemon_matrix[]`, and optional `host`
  fingerprint. `install_release_baseline.sh` accepts schema 1 or 2.

Headline regression (in addition to `.com` + stress): offline alg 13 /
nsec3-optout wall+RSS; daemon alg 13 / `release` profile p99. Other matrix
cells are recorded only.

## Required: commit the baseline *before* the tag

A tagged release is incomplete without `release-baselines/vX.Y.Z.json` in the
same release commit (or an immediately preceding commit that the tag includes).
Generate the report first, install the file, **then** version-bump / commit /
tag. Do **not** invent or hand-edit metrics. Never commit `tmp/release-reports/`.

```bash
# 1) Track B report — must PASS; keep the stamp dir (~1.5–2.5 h with matrix)
./scripts/release_performance_report.sh --run-gates --run-perf-matrix --include-inline --baseline previous

# 2) Install into the tree BEFORE tag
./scripts/install_release_baseline.sh vX.Y.Z tmp/release-reports/<stamp>/perf-baseline.json

# 3) Commit with the version bump, then tag
git add Cargo.toml Cargo.lock release-baselines/vX.Y.Z.json
git commit -m "Release vX.Y.Z"

# 4) After GitHub Release exists — upload zip only (baseline already in git)
./scripts/attach_release_report.sh vX.Y.Z tmp/release-reports/<stamp>
```

See [AGENTS.md](../AGENTS.md) § HOW TO CUT A RELEASE and
[DEVELOPMENT.md](../DEVELOPMENT.md) § Cutting a release.

Until the first green release adds a `v*.json`, `--baseline previous` is a
no-op and the history table shows an empty row.

Default regression thresholds (see `scripts/release_performance_report.py`):

- Peak RSS: fail at **+10%** vs baseline
- Wall time: fail at **+15%** vs baseline

The absolute `.com` RSS limit (8 GiB) remains a hard gate independent of baseline.
