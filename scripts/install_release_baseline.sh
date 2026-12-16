#!/usr/bin/env bash
# Copy a perf-baseline.json into release-baselines/vX.Y.Z.json (does not commit).
#
# usage:
#   ./scripts/install_release_baseline.sh v0.5.3 tmp/release-reports/<stamp>/perf-baseline.json
#   ./scripts/install_release_baseline.sh 0.5.3 path/to/perf-baseline.json
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TAG="${1:-}"
SRC="${2:-}"
[[ -n "$TAG" && -n "$SRC" ]] || {
  echo "usage: $0 vX.Y.Z PATH/to/perf-baseline.json" >&2
  exit 2
}
[[ "$TAG" == v* ]] || TAG="v${TAG}"
VER="${TAG#v}"
[[ -f "$SRC" ]] || {
  echo "FAIL: missing $SRC" >&2
  exit 1
}

DEST="release-baselines/v${VER}.json"
mkdir -p release-baselines
python3 - "$SRC" "$DEST" "$VER" <<'PY'
import json, sys
from pathlib import Path

src, dest, ver = sys.argv[1:4]
data = json.loads(Path(src).read_text(encoding="utf-8"))
schema = data.get("schema") if isinstance(data, dict) else None
if schema not in (1, 2):
    raise SystemExit(f"FAIL: {src} is not a schema=1 or schema=2 perf baseline")
data["version"] = ver
Path(dest).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
print(dest)
PY
echo "installed $DEST (not committed)"
