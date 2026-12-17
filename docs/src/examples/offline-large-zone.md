# Example: large synthetic zone under an RSS cap

Build a com-like unsigned zone, sign with a hard peak-RSS limit, and keep
scratch on a dedicated filesystem.

## Generate

```bash
mkdir -p /var/tmp/dwg-zones /var/tmp/dwg-spill keys
dwg-dnssec-signer genzone \
  -o /var/tmp/dwg-zones/example.zone \
  --apex example. \
  --owners 1000000 \
  --secure-frac 0.1 \
  --progress
```

## Keys (CSK for a lab)

```bash
dwg-dnssec-signer keygen \
  --zone example. --algorithm 13 --role csk --out-dir keys/
```

## Sign with spill

```bash
dwg-dnssec-signer sign \
  --zone example. \
  --input /var/tmp/dwg-zones/example.zone \
  --output /var/tmp/dwg-zones/example.signed \
  --key-dir keys/ \
  --denial nsec3optout \
  --memory-limit 8G \
  --tmpdir /var/tmp/dwg-spill \
  --start-clean \
  --threads "$(nproc)" \
  --stats \
  --tui
```

`--tui` shows the signing process (phases, RSS, CPU). Use `--progress-lines`
instead when you need a log-friendly newline stream (for example under
`tee`).

Tips:

- Peak **RSS** is the gate; page cache is excluded. Prefer a real disk (or
  XFS/ext4) for `--tmpdir`; `--direct-io` is Linux-only and fails on tmpfs.
- Forced-spill lab: lower `--memory-limit` (e.g. `64M`) and keep `--skip-clean`
  to inspect runs under the spill directory.
- Headline timing target: NSEC3 **with opt-out**, algorithm 13.

See also: [`genzone`](../reference/offline/genzone.md),
[`scripts/bench_com.sh`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/scripts/bench_com.sh).
