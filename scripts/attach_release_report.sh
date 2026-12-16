#!/usr/bin/env bash
# Zip a Track B report directory and attach it to a GitHub Release.
#
# Does not create the tag or the Release — run after `gh release create`
# (or after release.yml has published the tag).
#
# usage:
#   ./scripts/attach_release_report.sh v0.5.3 tmp/release-reports/<stamp>
#   ./scripts/attach_release_report.sh v0.5.3   # newest tmp/release-reports/*/manifest.json
#   DRY_RUN=1 ./scripts/attach_release_report.sh v0.5.3 …
#
# Prefer installing the baseline BEFORE the tag/commit (see AGENTS.md).
# If release-baselines/vX.Y.Z.json is missing but the report has
# perf-baseline.json, this script still installs it and warns you to commit —
# that is a late fallback, not the happy path.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TAG="${1:-}"
REPORT_DIR="${2:-}"
DRY_RUN="${DRY_RUN:-0}"

usage() {
  echo "usage: $0 vX.Y.Z [REPORT_DIR]" >&2
  echo "  REPORT_DIR defaults to newest tmp/release-reports/*/manifest.json parent" >&2
}

[[ -n "$TAG" ]] || { usage; exit 2; }
[[ "$TAG" == v* ]] || TAG="v${TAG}"
VER="${TAG#v}"

if [[ -z "$REPORT_DIR" ]]; then
  REPORT_DIR="$(python3 - <<'PY'
from pathlib import Path
root = Path("tmp/release-reports")
if not root.is_dir():
    raise SystemExit("")
cands = sorted(root.glob("*/manifest.json"), key=lambda p: p.stat().st_mtime, reverse=True)
print(str(cands[0].parent) if cands else "")
PY
)"
fi
[[ -n "$REPORT_DIR" && -d "$REPORT_DIR" ]] || {
  echo "FAIL: report dir missing (pass REPORT_DIR or run release_performance_report.sh first)" >&2
  exit 1
}
REPORT_DIR="$(cd "$REPORT_DIR" && pwd)"

need() {
  local f="$1"
  [[ -f "$REPORT_DIR/$f" ]] || {
    echo "FAIL: missing $REPORT_DIR/$f" >&2
    exit 1
  }
}

need summary.md
need report-meta.json
# manifest is strongly preferred
if [[ ! -f "$REPORT_DIR/manifest.json" ]]; then
  echo "WARN: no manifest.json — attaching anyway" >&2
fi

# Soft-check verdict when present
if [[ -f "$REPORT_DIR/manifest.json" ]]; then
  python3 - "$REPORT_DIR/manifest.json" <<'PY' || true
import json, sys
man = json.load(open(sys.argv[1]))
v = man.get("verdict")
print(f"  manifest verdict: {v}")
if v and v != "PASS":
    print(f"WARN: attaching a report whose verdict is {v!r} (expected PASS)", file=sys.stderr)
PY
fi

STAGING="$(mktemp -d "${TMPDIR:-/tmp}/dwg-release-report.XXXXXX")"
cleanup() { rm -rf "$STAGING"; }
trap cleanup EXIT

PACK_DIR="$STAGING/dwg-dnssec-signer-${TAG}-release-report"
mkdir -p "$PACK_DIR"

# Prefer a stable, small set of files for the public asset.
for f in summary.md manifest.json report-meta.json perf-baseline.json \
  release-performance-compliance.html release-performance-compliance.md \
  gates.json integration.json offline_matrix.json daemon_matrix.json; do
  if [[ -f "$REPORT_DIR/$f" ]]; then
    cp -a "$REPORT_DIR/$f" "$PACK_DIR/"
  fi
done
# Optional PDF
if [[ -f "$REPORT_DIR/release-performance-compliance.pdf" ]]; then
  cp -a "$REPORT_DIR/release-performance-compliance.pdf" "$PACK_DIR/"
fi
# Optional UI E2E / IXFR subdirs (summaries only if small)
if [[ -d "$REPORT_DIR/ui-e2e" ]]; then
  mkdir -p "$PACK_DIR/ui-e2e"
  find "$REPORT_DIR/ui-e2e" -maxdepth 2 \( -name '*.json' -o -name '*.md' -o -name 'index.html' \) \
    -exec cp -a {} "$PACK_DIR/ui-e2e/" \; 2>/dev/null || true
fi
if [[ -f "$REPORT_DIR/ixfr-e2e/report.json" ]]; then
  mkdir -p "$PACK_DIR/ixfr-e2e"
  cp -a "$REPORT_DIR/ixfr-e2e/report.json" "$PACK_DIR/ixfr-e2e/"
fi

OUT_ZIP="$ROOT/tmp/release-reports/dwg-dnssec-signer-${TAG}-release-report.zip"
mkdir -p "$(dirname "$OUT_ZIP")"
rm -f "$OUT_ZIP"
(
  cd "$STAGING"
  zip -qr "$OUT_ZIP" "dwg-dnssec-signer-${TAG}-release-report"
)
echo "wrote $OUT_ZIP"

BASELINE_DEST="release-baselines/v${VER}.json"
if [[ -f "$BASELINE_DEST" ]]; then
  echo "baseline already in tree: $BASELINE_DEST (good — should be in the tagged commit)"
elif [[ -f "$REPORT_DIR/perf-baseline.json" ]]; then
  echo "WARN: $BASELINE_DEST missing — installing now. Commit it; prefer installing BEFORE the tag." >&2
  "$ROOT/scripts/install_release_baseline.sh" "$TAG" "$REPORT_DIR/perf-baseline.json" || true
else
  echo "WARN: no perf-baseline.json in report and no $BASELINE_DEST in tree" >&2
fi

if [[ "$DRY_RUN" == "1" ]]; then
  echo "DRY_RUN=1 — skip gh release upload"
  echo "would run: gh release upload $TAG $OUT_ZIP --clobber"
  exit 0
fi

command -v gh >/dev/null 2>&1 || {
  echo "FAIL: gh not installed; zip is ready at $OUT_ZIP" >&2
  exit 1
}

# Require the Release to already exist (do not create tags here).
if ! gh release view "$TAG" >/dev/null 2>&1; then
  echo "FAIL: GitHub Release $TAG does not exist yet." >&2
  echo "  Create/tag first (release.yml or gh release create), then re-run." >&2
  echo "  Zip kept at: $OUT_ZIP" >&2
  exit 1
fi

gh release upload "$TAG" "$OUT_ZIP" --clobber
echo "uploaded $OUT_ZIP → release $TAG"

if [[ -f "$BASELINE_DEST" ]] && ! git -C "$ROOT" ls-files --error-unmatch "$BASELINE_DEST" >/dev/null 2>&1; then
  echo
  echo "WARN: $BASELINE_DEST is not tracked — commit it into the release (should have been before the tag):"
  echo "  git add $BASELINE_DEST && git commit -m 'Add release baseline for ${TAG}'"
fi
