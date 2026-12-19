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

Headline regression (in addition to `.com` + stress): offline alg 13 /
nsec3optout wall+RSS; daemon alg 13 / `release` profile p99. Other matrix
cells are recorded only.

## Required: commit the baseline *before* the tag

A tagged release is incomplete without `release-baselines/vX.Y.Z.json` in the
same release commit (or an immediately preceding commit that the tag includes).
Do **not** invent or hand-edit metrics. Never commit `tmp/release-reports/`.

Full cut order (report → install → version bump → tag → attach zip):
[RELEASE.md](../RELEASE.md) Track B / do-release.

Until the first green release adds a `v*.json`, `--baseline previous` is a
no-op and the history table shows an empty row.

Default regression thresholds (see `scripts/release_performance_report.py`):

- Peak RSS: fail at **+10%** vs baseline
- Wall time: fail at **+15%** vs baseline

The absolute `.com` RSS limit (8 GiB) remains a hard gate independent of baseline.
