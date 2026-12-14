#!/usr/bin/env bash
# Watched CSK parent-DS roll against the lab parent zone (example.).
# Requires: compose up (primary, signer, parent-agent), bootstrap keys/DS.
#
# Timing uses compressed gates (~10–30s) so the lab is watchable.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

need_secret
ZONE="example.com."
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

echo "==> Current rollover status"
ctl rollover-status "$ZONE" || true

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

phase_of() {
  ctl --quiet rollover-status "$ZONE" 2>/dev/null \
    | sed -n 's/.*"phase"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1
}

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
echo
echo "Parent DS at primary:"
dig_at primary example.com DS || true
echo
echo "Done. JFDI break-glass (lab only — screams in status/events):"
echo "  ctl rollover-advance $ZONE --jfdi 'lab break-glass reason'"
