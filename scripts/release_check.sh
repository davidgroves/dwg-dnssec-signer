#!/usr/bin/env bash
# Pre-tag guard: refuse to treat a commit as tag-ready unless evidence matches.
#
# usage:
#   ./scripts/release_check.sh              # check HEAD vs latest report / Cargo.toml
#   ./scripts/release_check.sh v0.5.3       # intended tag version
#   REPORT_DIR=tmp/release-reports/... ./scripts/release_check.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INTENDED_TAG="${1:-}"
REPORT_DIR="${REPORT_DIR:-}"

fail() { echo "FAIL: $*" >&2; exit 1; }
note() { echo "  $*"; }

echo "==> release_check (pre-tag guard)"

# --- Cargo.toml version ---
CARGO_VER="$(python3 - <<'PY'
import re, pathlib
text = pathlib.Path("Cargo.toml").read_text()
m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
print(m.group(1) if m else "")
PY
)"
[[ -n "$CARGO_VER" ]] || fail "could not parse Cargo.toml version"
note "Cargo.toml version: $CARGO_VER"

if [[ -n "$INTENDED_TAG" ]]; then
  TAG_VER="${INTENDED_TAG#v}"
  [[ "$TAG_VER" == "$CARGO_VER" ]] || fail "tag $INTENDED_TAG does not match Cargo.toml $CARGO_VER"
  note "intended tag matches Cargo.toml"
fi

# --- git SHA ---
SHA="$(git -C "$ROOT" rev-parse HEAD)"
DIRTY=0
git -C "$ROOT" diff --quiet || DIRTY=1
git -C "$ROOT" diff --cached --quiet || DIRTY=1
note "HEAD: $SHA dirty=$DIRTY"
[[ "$DIRTY" -eq 0 ]] || fail "working tree dirty — commit or stash before tagging"

# --- locate report / manifest ---
if [[ -z "$REPORT_DIR" ]]; then
  # Prefer newest tmp/release-reports/*/manifest.json
  REPORT_DIR="$(python3 - <<'PY'
from pathlib import Path
root = Path("tmp/release-reports")
if not root.is_dir():
    print("")
    raise SystemExit
cands = sorted(root.glob("*/manifest.json"), key=lambda p: p.stat().st_mtime, reverse=True)
print(str(cands[0].parent) if cands else "")
PY
)"
fi
[[ -n "$REPORT_DIR" && -d "$REPORT_DIR" ]] || fail "no REPORT_DIR / tmp/release-reports/*/manifest.json — run release_gates with REPORT_DIR first"
note "report dir: $REPORT_DIR"

MANIFEST="$REPORT_DIR/manifest.json"
[[ -f "$MANIFEST" ]] || fail "missing $MANIFEST"

python3 - "$MANIFEST" "$SHA" <<'PY'
import json, sys
path, expected = sys.argv[1:3]
man = json.load(open(path))
got = (man.get("git") or {}).get("sha")
if not got:
    raise SystemExit("FAIL: manifest missing git.sha")
if not (got.startswith(expected[:12]) or expected.startswith(got[:12])):
    raise SystemExit(f"FAIL: manifest sha {got} != HEAD {expected}")
if man.get("git", {}).get("dirty"):
    raise SystemExit("FAIL: manifest recorded dirty tree")
verdict = man.get("verdict")
if verdict != "PASS":
    raise SystemExit(f"FAIL: manifest verdict is {verdict!r}, need PASS")
stages = man.get("stages") or {}
for req in ("integration", "stress_rss", "bench_com"):
    st = (stages.get(req) or {}).get("status")
    if st != "passed":
        raise SystemExit(f"FAIL: stage {req} status={st!r}, need passed")
skips = int(man.get("soft_skips") or 0)
if skips:
    raise SystemExit(f"FAIL: soft_skips={skips}")
print("  manifest: PASS for matching SHA")
PY

# --- cargo package ---
echo "==> cargo package --locked (dry list)"
cargo package --locked --allow-dirty=false --list >/dev/null \
  || fail "cargo package --locked failed"

# --- optional: CI green via gh ---
if command -v gh >/dev/null 2>&1; then
  echo "==> checking GitHub Actions for $SHA (best-effort)"
  if gh run list --commit "$SHA" --workflow CI --limit 5 --json conclusion,status,databaseId \
    2>/dev/null | python3 -c '
import json,sys
runs=json.load(sys.stdin)
if not runs:
    print("  NOTE: no CI runs found for this SHA (ok if not pushed)")
    raise SystemExit(0)
ok=any(r.get("conclusion")=="success" for r in runs)
pending=any(r.get("status")!="completed" for r in runs)
if pending:
    print("  NOTE: CI still running")
    raise SystemExit(0)
if not ok:
    raise SystemExit("FAIL: no successful CI run for this SHA")
print("  CI: at least one successful run")
'; then
    true
  else
    fail "CI check failed"
  fi
else
  note "gh not installed — skip remote CI check"
fi

echo
echo "PASS: release_check (tag-ready for v${CARGO_VER})"
