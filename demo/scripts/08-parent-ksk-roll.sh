#!/usr/bin/env bash
# Watched CSK parent-DS roll for TLD demo. (DS in fake-root zone ".").
# Requires: compose up (primary, fake-root, signer, parent-agent), bootstrap keys/DS.
#
# Signer [zones.parent_ds] uses servers=["fake-root:53"] with require_parent_evidence.
#
# Timing uses compressed gates (~10–30s) so the lab is watchable.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

need_secret
ZONE="demo."
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

phase_of() {
  # Nested roll.phase from status JSON (compact one-liner from ctl).
  local json
  json="$(ctl rollover-status "$ZONE" 2>/dev/null || true)"
  printf '%s' "$json" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    r = d.get("roll") or {}
    print(r.get("phase") or "")
except Exception:
    print("")
' 2>/dev/null || true
}

echo "==> Current rollover status"
ctl rollover-status "$ZONE" || true

# Clear a stuck prior roll so this script is re-runnable.
prior="$(phase_of || true)"
if [[ -n "$prior" && "$prior" != "done" && "$prior" != "aborted" ]]; then
  echo "==> Aborting prior in-progress roll (phase=$prior)"
  ctl rollover-abort --zone "$ZONE" || true
fi

echo "==> Start CSK roll with compressed lab timing"
ctl rollover-start "$ZONE" \
  --method csk \
  --timing-ttl-dnskey 5 \
  --timing-ttl-ds 5 \
  --timing-propagation-delay 5 \
  --timing-publish-safety 5 \
  --timing-signature-validity 30 \
  --timing-retire-safety 5 \
  --timing-parent-registration-delay 0

echo "==> Advance through prepublish (wait ~20s for propagation)"
sleep 22
ctl rollover-advance "$ZONE" --resign-percent 100 || true

echo "==> Drive toward wait_parent_ds"
for _ in $(seq 1 12); do
  ph="$(phase_of || true)"
  echo "    phase=$ph"
  case "$ph" in
    wait_parent_ds|wait_parent_ds_remove|done|aborted) break ;;
    *)
      ctl rollover-advance "$ZONE" --resign-percent 100 || true
      sleep 3
      ;;
  esac
done

echo "==> WAITING ON PARENT — parent-agent UPDATEs DS at primary then auto-acks"
echo "    (After ack, ids ≈ DprpP+TTLds+publish-safety must elapse before activate)"
echo "    Watch: (cd demo && docker compose logs -f parent-agent)"
for _ in $(seq 1 40); do
  ph="$(phase_of || true)"
  echo "    phase=$ph"
  case "$ph" in
    wait_parent_ds)
      ctl rollover-advance "$ZONE" --resign-percent 100 >/dev/null 2>&1 || true
      sleep 3
      ;;
    *)
      break
      ;;
  esac
done

echo "==> Continue through remaining phases (ids wait + agent remove)"
for _ in $(seq 1 80); do
  ph="$(phase_of || true)"
  echo "    phase=$ph"
  case "$ph" in
    done|aborted) break ;;
    wait_parent_ds|wait_parent_ds_remove)
      sleep 3
      ctl rollover-advance "$ZONE" --resign-percent 100 >/dev/null 2>&1 || true
      ;;
    *)
      sleep 5
      ctl rollover-advance "$ZONE" --resign-percent 100 || true
      ;;
  esac
done

echo "==> Final status"
ctl rollover-status "$ZONE"
final="$(phase_of || true)"
echo
echo "Parent DS RRset (DS for demo. at fake-root):"
dig_at fake-root demo. DS +tcp 2>/dev/null || true
echo
if [[ "$final" != "done" ]]; then
  echo "ERROR: expected phase=done, got phase=${final:-unknown}" >&2
  echo "JFDI break-glass (lab only): ctl rollover-advance $ZONE --jfdi 'lab break-glass reason'" >&2
  exit 1
fi
echo "OK — CSK parent-DS roll completed (phase=done)."
