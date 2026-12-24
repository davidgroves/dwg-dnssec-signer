#!/usr/bin/env bash
# Attended Track A + Track B release program with a live step board.
#
# usage:
#   ./scripts/do-release.sh --version v0.6.1
#   ./scripts/do-release.sh --version v0.6.1 --auto-approve
#   ./scripts/do-release.sh --resume [DIR]
#   ./scripts/do-release.sh --clean --version v0.6.1
#   ./scripts/do-release.sh --version v0.6.1 --ixfr --ui-e2e --mtl
#   ./scripts/do-release.sh --help
#
# Resume can fix failed evidence stages. Tagging/cut requires a clean full
# PASS (--clean). See RELEASE.md § do-release.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

STATE_PY=(python3 -B "$ROOT/scripts/do_release_state.py")
TUI_PY=(python3 -B "$ROOT/scripts/do_release_tui.py")
MANIFEST_PY=(python3 -B "$ROOT/scripts/release_manifest.py")

VERSION=""
AUTO_APPROVE=0
RESUME=0
CLEAN=0
IXFR=0
UI_E2E=0
MTL=0
RUN_DIR=""
DRY_RUN=0
SKIP_TRACK_A=0
NO_TUI=0
PROGRESS_FLAG="--progress-lines"

usage() {
  cat <<'EOF'
usage: ./scripts/do-release.sh --version vX.Y.Z [options]
       ./scripts/do-release.sh --resume [DIR] [--version vX.Y.Z] [options]

Attended Track A+B release program. Shows a step board, confirms before long
or irreversible steps, and can resume after a fixed failure.

Required for a new cut:
  --version vX.Y.Z     Intended release tag / Cargo.toml version

Options:
  --auto-approve       Skip confirms when the step's gate is green (YOLO green)
  --resume [DIR]       Resume newest (or given) stamp; cut stays blocked
  --clean              New stamp; only a clean full PASS unlocks cut steps
  --run-dir DIR        Explicit stamp directory
  --ixfr               Enable IXFR E2E (demo lab must already be up)
  --ui-e2e             Enable Playwright UI E2E (demo lab UI must be up)
  --mtl                Enable MTL / pqc_ldns interop stage
  --skip-track-a       Do not query GitHub Actions (local-only; still logged)
  --dry-run            Show board + planned steps; do not run gates/cut
  --no-tui             Plain logs only (still prints the checklist)
  --tui                Redraw checklist between steps (default on TTY)
  -h, --help           This help

Cut rule: a resumed or partial run may repair failed stages, but install
baseline / bump / tag / attach require clean_full_run from a --clean run.
EOF
}

fail() { echo "FAIL: $*" >&2; exit 1; }
note() { echo "==> $*"; }

confirm() {
  local prompt="$1"
  local gate_ok="${2:-0}"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "  [dry-run] would ask: $prompt"
    return 0
  fi
  if [[ "$AUTO_APPROVE" -eq 1 && "$gate_ok" -eq 1 ]]; then
    echo "  [auto-approve] $prompt → yes"
    return 0
  fi
  if [[ ! -t 0 ]]; then
    fail "non-interactive stdin; pass --auto-approve or run on a TTY"
  fi
  local ans=""
  read -r -p "  $prompt [y/N] " ans || true
  case "$ans" in
    y|Y|yes|YES) return 0 ;;
    *) echo "aborted"; exit 1 ;;
  esac
}

state() { "${STATE_PY[@]}" "$@"; }
board() {
  if [[ "$NO_TUI" -eq 1 ]]; then
    return 0
  fi
  echo
  "${TUI_PY[@]}" --report-dir "$RUN_DIR" || true
  echo
}

set_step() {
  local step="$1" status="$2"
  shift 2
  state set --report-dir "$RUN_DIR" --step "$step" --status "$status" "$@"
}

step_status() {
  state get --report-dir "$RUN_DIR" --field step_status --step "$1"
}

should_run() {
  local st
  st="$(step_status "$1")"
  case "$st" in
    pending|failed) return 0 ;;
    *) return 1 ;;
  esac
}

# --- parse args ---
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      shift
      [[ $# -gt 0 ]] || fail "missing --version value"
      VERSION="$1"
      ;;
    --auto-approve) AUTO_APPROVE=1 ;;
    --resume)
      RESUME=1
      if [[ $# -gt 1 && "$2" != -* ]]; then
        shift
        RUN_DIR="$1"
      fi
      ;;
    --clean) CLEAN=1 ;;
    --run-dir)
      shift
      [[ $# -gt 0 ]] || fail "missing --run-dir value"
      RUN_DIR="$1"
      ;;
    --ixfr) IXFR=1 ;;
    --ui-e2e) UI_E2E=1 ;;
    --mtl) MTL=1 ;;
    --skip-track-a) SKIP_TRACK_A=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --no-tui) NO_TUI=1 ;;
    --tui) NO_TUI=0 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "unknown flag: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [[ "$RESUME" -eq 1 && "$CLEAN" -eq 1 ]]; then
  fail "use either --resume or --clean, not both"
fi

# Default to clean new run when neither resume nor explicit run-dir
if [[ "$RESUME" -eq 0 && -z "$RUN_DIR" ]]; then
  CLEAN=1
fi

if [[ "$CLEAN" -eq 1 || ( "$RESUME" -eq 0 && -z "$RUN_DIR" ) ]]; then
  [[ -n "$VERSION" ]] || fail "--version vX.Y.Z is required for a new/clean run"
fi

[[ "$VERSION" == v* || -z "$VERSION" ]] || VERSION="v${VERSION}"

INIT_ARGS=()
[[ "$IXFR" -eq 1 ]] && INIT_ARGS+=(--ixfr)
[[ "$UI_E2E" -eq 1 ]] && INIT_ARGS+=(--ui-e2e)
[[ "$MTL" -eq 1 ]] && INIT_ARGS+=(--mtl)
[[ "$AUTO_APPROVE" -eq 1 ]] && INIT_ARGS+=(--auto-approve)

if [[ "$RESUME" -eq 1 ]]; then
  if [[ -z "$RUN_DIR" ]]; then
    RUN_DIR="$(state find-resume)"
  fi
  [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]] || fail "nothing to resume (pass --run-dir or run a clean cut first)"
  RUN_DIR="$(cd "$RUN_DIR" && pwd)"
  note "resuming $RUN_DIR (cut remains blocked until a later --clean PASS)"
  ENSURE=(ensure-resume --report-dir "$RUN_DIR" "${INIT_ARGS[@]}")
  [[ -n "$VERSION" ]] && ENSURE+=(--version "$VERSION")
  state "${ENSURE[@]}"
elif [[ -n "$RUN_DIR" && -f "$RUN_DIR/do-release-state.json" && "$CLEAN" -eq 0 ]]; then
  RUN_DIR="$(cd "$RUN_DIR" && pwd)"
  note "continuing existing stamp $RUN_DIR"
else
  STAMP="$(state stamp)"
  RUN_DIR="$ROOT/tmp/release-reports/$STAMP"
  mkdir -p "$RUN_DIR"
  note "new clean stamp $RUN_DIR"
  state init --report-dir "$RUN_DIR" --version "$VERSION" "${INIT_ARGS[@]}"
fi

TAG="$(state get --report-dir "$RUN_DIR" --field tag)"
VER="$(state get --report-dir "$RUN_DIR" --field version)"
export REPORT_DIR="$RUN_DIR"

board

if [[ "$DRY_RUN" -eq 1 ]]; then
  note "dry-run only — not executing gates or cut"
  next="$(state get --report-dir "$RUN_DIR" --field next || true)"
  echo "  next step: ${next:-none}"
  exit 0
fi

# ---------- helpers for evidence stages ----------
run_logged() {
  local log="$1"
  shift
  set +e
  "$@" 2>&1 | tee "$log"
  local rc=${PIPESTATUS[0]}
  set -e
  return "$rc"
}

# ---------- prereqs ----------
if should_run prereqs; then
  set_step prereqs running
  board
  confirm "Check prerequisites (disk, docker/act, BIND tools, .com)?" 1
  missing=0
  need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
      echo "  missing command: $1"
      missing=1
    fi
  }
  need_cmd cargo
  need_cmd python3
  need_cmd git
  need_cmd act
  need_cmd dnssec-verify
  need_cmd ldns-verify-zone
  if ! command -v docker >/dev/null 2>&1 && ! command -v podman >/dev/null 2>&1; then
    echo "  missing docker or podman"
    missing=1
  else
    echo "  container engine: $(command -v docker || command -v podman)"
  fi
  ZONE=""
  if [[ -n "${ZONE_FILE:-}" && -f "${ZONE_FILE}" ]]; then
    ZONE="$ZONE_FILE"
  elif [[ -f "$ROOT/zones/com.unsigned" ]]; then
    ZONE="$ROOT/zones/com.unsigned"
  elif [[ -f "$ROOT/comzone/com.txt" ]]; then
    ZONE="$ROOT/comzone/com.txt"
  fi
  if [[ -z "$ZONE" ]]; then
    echo "  missing .com zone (zones/com.unsigned or comzone/com.txt)"
    missing=1
  else
    echo "  .com zone: $ZONE"
  fi
  if [[ "$missing" -ne 0 ]]; then
    set_step prereqs failed --note "missing prerequisites"
    board
    fail "prerequisites incomplete (see RELEASE.md)"
  fi
  "${MANIFEST_PY[@]}" --report-dir "$RUN_DIR" --init || true
  set_step prereqs passed
fi

# ---------- Track A ----------
if should_run track_a; then
  set_step track_a running
  board
  SHA="$(git rev-parse HEAD)"
  if [[ "$SKIP_TRACK_A" -eq 1 ]]; then
    confirm "Skip Track A CI check for $SHA? (operator asserts CI green)" 0
    set_step track_a passed --note "operator skipped Track A query (--skip-track-a)"
  else
    confirm "Verify Track A CI is green for $SHA?" 1
    if ! command -v gh >/dev/null 2>&1; then
      set_step track_a failed --note "gh not installed"
      fail "gh CLI required for Track A check (or pass --skip-track-a)"
    fi
    # Prefer successful CI workflow run containing this SHA
    set +e
    ci_json="$(gh run list --workflow=ci.yml --limit 30 --json databaseId,headSha,conclusion,status,url 2>/dev/null)"
    set -e
    ok="$(python3 -c "
import json, sys
sha='$SHA'
runs=json.loads(sys.argv[1] or '[]')
for r in runs:
    if (r.get('headSha') or '').startswith(sha[:12]) or sha.startswith((r.get('headSha') or '')[:12]):
        if r.get('conclusion')=='success' and r.get('status')=='completed':
            print(r.get('url') or 'ok')
            raise SystemExit(0)
print('')
" "$ci_json")"
    if [[ -z "$ok" ]]; then
      set_step track_a failed --note "no successful ci.yml run for $SHA"
      board
      fail "Track A not green for $SHA — push/wait for CI or --skip-track-a"
    fi
    echo "  Track A green: $ok"
    set_step track_a passed --note "$ok"
  fi
  board
fi

# ---------- evidence stages (individual, for board + resume) ----------
run_evidence_stage() {
  # usage: run_evidence_stage [--self-log] STEP TITLE CMD...
  # --self-log: child already tees into REPORT_DIR/<step>.log (don't double-tee)
  local self_log=0
  if [[ "${1:-}" == "--self-log" ]]; then
    self_log=1
    shift
  fi
  local step="$1"
  local title="$2"
  shift 2
  if ! should_run "$step"; then
    return 0
  fi
  local log="$RUN_DIR/${step}.log"
  set_step "$step" running --log "$log"
  board
  confirm "Run ${title}? (log: $log)" 1
  local rc=0
  if [[ "$self_log" -eq 1 ]]; then
    set +e
    "$@"
    rc=$?
    set -e
  else
    set +e
    run_logged "$log" "$@"
    rc=$?
    set -e
  fi
  if [[ "$rc" -eq 0 ]]; then
    set_step "$step" passed --log "$log"
    case "$step" in
      integration|system_tests|stress_rss|bench_com|offline_matrix|daemon_matrix|ixfr_e2e|ui_e2e|mtl_interop)
        "${MANIFEST_PY[@]}" --report-dir "$RUN_DIR" --set-stage "$step" passed || true
        ;;
    esac
  else
    set_step "$step" failed --log "$log"
    "${MANIFEST_PY[@]}" --report-dir "$RUN_DIR" --set-stage "$step" failed || true
    board
    fail "${title} failed — fix, then: ./scripts/do-release.sh --resume $RUN_DIR"
  fi
  board
}

# Init manifest if needed
[[ -f "$RUN_DIR/manifest.json" ]] || "${MANIFEST_PY[@]}" --report-dir "$RUN_DIR" --init

if should_run integration; then
  run_evidence_stage --self-log integration "cargo release_integration.sh" \
    env REPORT_DIR="$RUN_DIR" "$ROOT/scripts/release_integration.sh"
  if ! "${MANIFEST_PY[@]}" --report-dir "$RUN_DIR" --parse-integration-log --fail-on-soft-skips; then
    set_step integration failed --note "soft-skips under require flags"
    fail "integration soft-skips"
  fi
fi

if should_run system_tests; then
  run_evidence_stage system_tests "run_system_tests.sh (act-wrapper)" \
    env REPORT_DIR="$RUN_DIR" "$ROOT/scripts/run_system_tests.sh"
fi

if should_run stress_rss; then
  run_evidence_stage stress_rss "stress_rss.py" \
    python3 -B "$ROOT/scripts/stress_rss.py"
fi

if should_run bench_com; then
  run_evidence_stage bench_com "bench_com.sh (.com 8GiB)" \
    "$ROOT/scripts/bench_com.sh" "$PROGRESS_FLAG"
fi

if should_run offline_matrix; then
  run_evidence_stage offline_matrix "bench_offline_matrix.sh" \
    env REPORT_DIR="$RUN_DIR" "$ROOT/scripts/bench_offline_matrix.sh"
fi

if should_run daemon_matrix; then
  set_step daemon_matrix running --log "$RUN_DIR/daemon_matrix.log"
  board
  confirm "Run daemon paced-rate matrix? (soft-skip OK if lab down)" 1
  set +e
  env REPORT_DIR="$RUN_DIR" "$ROOT/scripts/bench_daemon_matrix.sh" 2>&1 | tee "$RUN_DIR/daemon_matrix.log"
  dm_rc=${PIPESTATUS[0]}
  set -e
  if [[ -f "$RUN_DIR/daemon_matrix.json" && "$dm_rc" -eq 0 ]]; then
    set_step daemon_matrix passed --log "$RUN_DIR/daemon_matrix.log"
    "${MANIFEST_PY[@]}" --report-dir "$RUN_DIR" --set-stage daemon_matrix passed || true
  else
    set_step daemon_matrix skipped --note "lab down or soft-skip" --log "$RUN_DIR/daemon_matrix.log"
    "${MANIFEST_PY[@]}" --report-dir "$RUN_DIR" --set-stage daemon_matrix skipped || true
  fi
  board
fi

if [[ "$IXFR" -eq 1 ]] && should_run ixfr_e2e; then
  export RUN_IXFR=1
  run_evidence_stage ixfr_e2e "ixfr_e2e_stress.py" \
    python3 -B "$ROOT/scripts/ixfr_e2e_stress.py" --out-dir "$RUN_DIR/ixfr-e2e"
fi

if [[ "$UI_E2E" -eq 1 ]] && should_run ui_e2e; then
  export RUN_UI_E2E=1
  export UI_E2E_REQUIRE=1
  export UI_E2E_MUTATE="${UI_E2E_MUTATE:-1}"
  export UI_E2E_REPORT_DIR="${UI_E2E_REPORT_DIR:-$RUN_DIR/ui-e2e}"
  run_evidence_stage --self-log ui_e2e "demo/scripts/ui-e2e.sh (Playwright)" \
    "$ROOT/demo/scripts/ui-e2e.sh"
fi

if [[ "$MTL" -eq 1 ]] && should_run mtl_interop; then
  set_step mtl_interop running --log "$RUN_DIR/mtl_interop.log"
  board
  confirm "Run MTL interop (DWG_REQUIRE_PQC_LDNS=1)?" 1
  if run_logged "$RUN_DIR/mtl_interop.log" \
    env DWG_REQUIRE_PQC_LDNS=1 cargo test --test mtl_interop --locked; then
    set_step mtl_interop passed
    "${MANIFEST_PY[@]}" --report-dir "$RUN_DIR" --set-stage mtl_interop passed || true
  else
    set_step mtl_interop failed
    board
    fail "mtl_interop failed"
  fi
  board
fi

# ---------- assemble report ----------
if should_run assemble_report; then
  set_step assemble_report running --log "$RUN_DIR/assemble_report.log"
  board
  confirm "Assemble performance report + baseline compare (--baseline previous)?" 1
  # Refresh gates.json summary for assembler
  python3 - <<PY
import json
from pathlib import Path
rd = Path("$RUN_DIR")
man = {}
mp = rd / "manifest.json"
if mp.is_file():
    man = json.loads(mp.read_text())
stages = man.get("stages") or {}
def st(name):
    info = stages.get(name) or {}
    return info.get("status") or "unverified"
gates = {
    "integration_status": st("integration"),
    "system_tests_status": st("system_tests"),
    "stress_status": st("stress_rss"),
    "com_status": st("bench_com"),
    "ixfr_status": st("ixfr_e2e"),
    "ui_e2e_status": st("ui_e2e"),
    "mtl_status": st("mtl_interop"),
    "integration_passed": st("integration") == "passed",
    "system_tests_passed": st("system_tests") == "passed",
    "stress_passed": st("stress_rss") == "passed",
    "com_passed": st("bench_com") == "passed",
    "ixfr_passed": st("ixfr_e2e") == "passed",
    "ui_e2e_passed": st("ui_e2e") == "passed",
    "mtl_passed": st("mtl_interop") == "passed",
    "ixfr_ran": st("ixfr_e2e") == "passed",
    "passed": all(st(n) == "passed" for n in ("integration","system_tests","stress_rss","bench_com")),
    "stress_log": str(rd / "stress_rss.log") if (rd / "stress_rss.log").is_file() else None,
    "com_run": None,
    "com_zone": None,
    "ixfr_report": None,
}
# Keep .com / IXFR measurement paths so the baseline is not written with com=null.
prev = {}
gp = rd / "gates.json"
if gp.is_file():
    try:
        prev = json.loads(gp.read_text())
    except json.JSONDecodeError:
        prev = {}
com_stage = stages.get("bench_com") or {}
com_run = com_stage.get("com_run") or prev.get("com_run")
com_zone = com_stage.get("com_zone") or prev.get("com_zone")
if not com_run:
    log = rd / "bench_com.log"
    if log.is_file():
        for line in log.read_text(errors="replace").splitlines():
            if line.startswith("run="):
                com_run = line.split("=", 1)[1].split()[0]
                break
if not com_zone:
    for cand in (Path("zones/com.unsigned"), Path("comzone/com.txt")):
        if cand.is_file():
            com_zone = str(cand.resolve())
            break
ixfr_stage = stages.get("ixfr_e2e") or {}
ixfr_report = ixfr_stage.get("report") or prev.get("ixfr_report")
if not ixfr_report:
    cand = rd / "ixfr-e2e" / "report.json"
    if cand.is_file():
        ixfr_report = str(cand)
gates["com_run"] = com_run
gates["com_zone"] = com_zone
gates["ixfr_report"] = ixfr_report

(rd / "gates.json").write_text(json.dumps(gates, indent=2) + "\n")
PY
  if run_logged "$RUN_DIR/assemble_report.log" \
    python3 -B "$ROOT/scripts/release_performance_report.py" \
      --run-dir "$RUN_DIR" \
      --include-inline \
      --baseline previous \
      --write-baseline; then
    set_step assemble_report passed --log "$RUN_DIR/assemble_report.log"
  else
    set_step assemble_report failed --log "$RUN_DIR/assemble_report.log"
    board
    fail "report assembly / baseline compare failed"
  fi
  board
fi

# ---------- clean gate ----------
if should_run clean_gate; then
  set_step clean_gate running
  board
  if ! state get --report-dir "$RUN_DIR" --field cut_allowed >/dev/null; then
    set_step clean_gate failed
    board
    fail "cut not allowed — need a clean full PASS (./scripts/do-release.sh --clean --version $TAG)"
  fi
  # Mark clean_full_run via set passed on clean_gate
  if ! set_step clean_gate passed; then
    board
    fail "clean_gate rejected"
  fi
  note "clean full run confirmed — cut steps unlocked"
  board
fi

# ---------- cut steps ----------
cut_or_die() {
  state get --report-dir "$RUN_DIR" --field cut_allowed >/dev/null \
    || fail "cut blocked — clean full PASS required"
}

if should_run install_baseline; then
  cut_or_die
  set_step install_baseline running
  board
  confirm "Install release-baselines/${TAG}.json from this stamp?" 1
  "$ROOT/scripts/install_release_baseline.sh" "$TAG" "$RUN_DIR/perf-baseline.json"
  set_step install_baseline passed
  board
fi

if should_run bump_commit; then
  cut_or_die
  set_step bump_commit running
  board
  confirm "Bump Cargo.toml to $VER, commit with baseline (Release $TAG)?" 1
  python3 - <<PY
from pathlib import Path
import re
p = Path("Cargo.toml")
text = p.read_text()
new, n = re.subn(r'(?m)^version\s*=\s*"[^"]*"', 'version = "$VER"', text, count=1)
if n != 1:
    raise SystemExit("failed to bump Cargo.toml version")
p.write_text(new)
print(f"Cargo.toml -> $VER")
PY
  # Refresh lock metadata if needed (usually no dep change)
  cargo metadata --format-version 1 --no-deps >/dev/null
  git add Cargo.toml Cargo.lock "release-baselines/${TAG}.json"
  if [[ -f CHANGELOG.md ]]; then
    git add CHANGELOG.md || true
  fi
  if git diff --cached --quiet; then
    echo "  nothing to commit (already at $VER with baseline?)"
  else
    git commit -m "Release ${TAG}"
  fi
  set_step bump_commit passed
  board
fi

if should_run release_check; then
  cut_or_die
  set_step release_check running
  board
  confirm "Run release_check.sh $TAG?" 1
  if REPORT_DIR="$RUN_DIR" "$ROOT/scripts/release_check.sh" "$TAG"; then
    set_step release_check passed
  else
    set_step release_check failed
    board
    fail "release_check failed"
  fi
  board
fi

if should_run tag_push; then
  cut_or_die
  set_step tag_push running
  board
  confirm "Create and push git tag $TAG (triggers release.yml)?" 1
  if git rev-parse "$TAG" >/dev/null 2>&1; then
    echo "  tag $TAG already exists locally"
  else
    git tag -a "$TAG" -m "Release $TAG"
  fi
  git push origin HEAD
  git push origin "$TAG"
  set_step tag_push passed
  board
fi

if should_run wait_release; then
  cut_or_die
  set_step wait_release running
  board
  confirm "Wait until GitHub Release $TAG exists?" 1
  if ! command -v gh >/dev/null 2>&1; then
    set_step wait_release failed --note "gh missing"
    fail "gh required to wait for release"
  fi
  note "polling gh release view $TAG (Ctrl-C to abort; resume later)"
  for _ in $(seq 1 180); do
    if gh release view "$TAG" >/dev/null 2>&1; then
      set_step wait_release passed
      board
      break
    fi
    sleep 20
  done
  if [[ "$(step_status wait_release)" != "passed" ]]; then
    set_step wait_release failed --note "timeout waiting for GitHub Release"
    board
    fail "GitHub Release $TAG not visible yet — re-run --resume after it exists"
  fi
fi

if should_run attach; then
  cut_or_die
  set_step attach running
  board
  confirm "Attach report zip to GitHub Release $TAG?" 1
  if "$ROOT/scripts/attach_release_report.sh" "$TAG" "$RUN_DIR"; then
    set_step attach passed
  else
    set_step attach failed
    board
    fail "attach_release_report.sh failed"
  fi
  board
fi

note "do-release complete for $TAG"
board
echo "Report dir: $RUN_DIR"
echo "Never commit tmp/release-reports/."
