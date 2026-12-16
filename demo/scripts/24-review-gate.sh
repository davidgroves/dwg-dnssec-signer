#!/usr/bin/env bash
# Review gates on a live daemon, driven through the control API (`ctl`):
#
#   A. Hold mode (`[zones.review] mode = "hold"`, periodic publish): an UPDATE + `ctl publish`
#      parks the signed candidate; the served zone does not change until an operator
#      `review-approve`s it. `review-reject` discards it (published view unchanged, serial
#      unchanged, changes stay dirty so the next publish carries them).
#   B. Roll candidate (`rollover-propose` -> candidate AXFR on `[daemon].review_listen` ->
#      `rollover-commit` / `rollover-discard`): the candidate is a point-in-time snapshot,
#      is AXFR-able without touching the served zone, and a later UPDATE invalidates it
#      (commit then refuses).
#
# The daemon is a throwaway container from the lab signer image on the lab network (see
# live-lib.sh); inline.toml, primary, and distribution are untouched. Zone: reviewlive.
# (Ed25519 CSK, nsec3 opt-out, periodic publish every 1h so only explicit publishes run.)
#
# Soft-skip (exit 0) when the lab is down. Exit 1 on a failed assertion.
#
#   ./demo/scripts/24-review-gate.sh
#   REVIEW_SKIP_CANDIDATE=1 ./demo/scripts/24-review-gate.sh   # hold mode only
#   LIVE_KEEP=1 ./demo/scripts/24-review-gate.sh               # leave dwg-lab-live-review running
set -euo pipefail
# shellcheck source=live-lib.sh
source "$(dirname "$0")/live-lib.sh"

ZONE="reviewlive."
ZRE="${ZONE//./\\.}"
SKIP_CAND="${REVIEW_SKIP_CANDIDATE:-0}"
REVIEW_PORT=4541

live_init review

header "Keygen Ed25519 CSK for $ZONE + config (review mode=hold, review_listen :$REVIEW_PORT)"
live_keygen "$ZONE" 15 csk
live_write_zone "$ZONE"
LIVE_DAEMON_EXTRA="review_listen = \"0.0.0.0:${REVIEW_PORT}\"
review_allow_transfer = [\"10.66.0.0/24\", \"127.0.0.1\", \"::1\"]"
live_write_config "$ZONE" <<'EOF'
[zones.denial]
mode = "nsec3"
opt_out = true
[zones.signing]
journal = 32
inception = "now-1h"
expiration = "now+14d"
publish_mode = "periodic"
publish_interval = "1h"
[zones.review]
mode = "hold"
[zones.rollover]
strategy = "manual"
EOF

header "Start live daemon ($LIVE_NAME)"
live_start "$ZONE"
live_ctl --quiet status >/dev/null 2>&1 || skip "control API on $LIVE_NAME unreachable"

review_ids() {
  # Prints held review ids for $ZONE, one per line.
  live_ctl reviews 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    for r in d.get("reviews", []):
        if r.get("zone") == sys.argv[1]:
            print(r.get("id", ""))
except Exception:
    pass
' "$ZONE"
}

axfr_owner() {
  # axfr_owner <owner> — 0 if the served AXFR contains the owner name.
  live_axfr "$ZONE" "$LIVE_DIR/probe.axfr"
  awk -v o="$1" 'tolower($1)==o {f=1} END {exit f?0:1}' "$LIVE_DIR/probe.axfr"
}

update_a() {
  # update_a <label> <addr>
  nsupdate_to "$LIVE_NAME" <<EOF
zone ${ZONE}
update add $1.${ZONE} 300 A $2
EOF
}

# =============================================================================
header "A1. UPDATE lands in the working zone but is not served yet (periodic publish)"
S0="$(live_serial "$ZONE")"
echo "    published serial S0=$S0"
update_a held 198.51.100.1
[[ "$(live_serial "$ZONE")" == "$S0" ]] || fail "serial moved before publish (periodic mode should hold it)"
axfr_owner "held.${ZONE}" && fail "held.${ZONE} visible before publish"
echo "    served zone unchanged after UPDATE"

header "A2. ctl publish → parked for review (nothing served)"
live_ctl --quiet publish "$ZONE" >/dev/null
id1="$(review_ids | head -1)"
[[ -n "$id1" ]] || fail "no held review after publish (is [zones.review] mode=hold active?)"
echo "    held review id=$id1"
[[ "$(live_serial "$ZONE")" == "$S0" ]] || fail "served serial changed while review is held"
axfr_owner "held.${ZONE}" && fail "held change served while review is pending"
echo "    served zone still at serial $S0"

header "A3. review-reject → discarded, published view unchanged"
live_ctl --quiet review-reject "$id1" >/dev/null
[[ -z "$(review_ids)" ]] || fail "review still listed after reject"
[[ "$(live_serial "$ZONE")" == "$S0" ]] || fail "serial changed after reject"
axfr_owner "held.${ZONE}" && fail "rejected change is being served"
live_ctl --quiet review-reject "$id1" >/dev/null 2>&1 && fail "second reject of $id1 unexpectedly succeeded (single-shot)"
echo "    rejected; zone still serial $S0; second reject refused"

header "A4. second change → publish → review-approve → served + verifies"
update_a ok 198.51.100.2
live_ctl --quiet publish "$ZONE" >/dev/null
id2="$(review_ids | head -1)"
[[ -n "$id2" ]] || fail "no held review for second publish"
axfr_owner "ok.${ZONE}" && fail "ok.${ZONE} visible before approve"
live_ctl --quiet review-approve "$id2" >/dev/null
[[ -z "$(review_ids)" ]] || fail "review still listed after approve"
S1="$(live_serial "$ZONE")"
[[ "$S1" -gt "$S0" ]] || fail "serial did not advance after approve ($S0 → $S1)"
axfr_owner "ok.${ZONE}" || fail "approved change ok.${ZONE} not served"
if axfr_owner "held.${ZONE}"; then
  echo "    (rejected change held.${ZONE} rode along: rejected changes stay dirty)"
fi
live_axfr "$ZONE" "$LIVE_DIR/approved.axfr"
live_intree_verify "$ZONE" approved.axfr || fail "in-tree verify rejected the approved zone"
echo "    approved: serial $S0 → $S1, zone verifies"

if [[ "$SKIP_CAND" == "1" ]]; then
  echo
  echo "OK — review hold gate passed (reject + approve). Roll candidate part skipped (REVIEW_SKIP_CANDIDATE=1)."
  exit 0
fi

# =============================================================================
TIMING=(
  --timing-ttl-dnskey 3
  --timing-ttl-ds 3
  --timing-propagation-delay 3
  --timing-publish-safety 3
  --timing-signature-validity 60
  --timing-retire-safety 3
  --timing-parent-registration-delay 0
)

cand_present() {
  live_ctl rollover-candidate "$ZONE" >"$LIVE_DIR/cand.json" 2>/dev/null || return 1
  python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
c = d.get("candidate", d)
sys.exit(0 if c else 1)
' "$LIVE_DIR/cand.json" 2>/dev/null
}

PROPOSE_ERR=""
propose() {
  # propose — retry until the next roll step is eligible (propagation gate).
  local i out=""
  for i in $(seq 1 20); do
    if out="$(live_ctl rollover-propose "$ZONE" 2>&1)"; then
      return 0
    fi
    sleep 2
  done
  # ctl only reports the HTTP status; fetch the JSON error body straight from the control API.
  local ip body
  ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$LIVE_NAME" | awk '{print $1}')"
  body="$(python3 - "$ip" "$LIVE_TOKEN" "$ZONE" <<'PY' 2>&1
import sys, urllib.request, urllib.error
ip, tok, zone = sys.argv[1:4]
req = urllib.request.Request(f"http://{ip}:9101/v1/zones/{zone}/rollover/propose", data=b"{}", method="POST",
    headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
try:
    print(urllib.request.urlopen(req, timeout=10).read().decode()[:400])
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode()[:400])
except Exception as e:
    print("error:", e)
PY
)"
  PROPOSE_ERR="${body}"
  echo "    last propose error: ${out:0:200} | ${body}" >&2
  return 1
}

review_axfr_count() {
  # review_axfr_count → RR lines served by the candidate AXFR on the review listener.
  dig_at_notsig "$LIVE_NAME" "$ZONE" AXFR -p "$REVIEW_PORT" +noall +answer 2>/dev/null \
    | awk 'END {print NR+0}'
}

header "B1. start a CSK roll (manual strategy), wait for the next step to become eligible"
live_ctl --quiet rollover-start "$ZONE" --method csk "${TIMING[@]}" >/dev/null
live_ctl rollover-status "$ZONE" >"$LIVE_DIR/status.json"
echo "    roll phase: $(python3 -c 'import json; print((json.load(open("'"$LIVE_DIR"'/status.json")).get("roll") or {}).get("phase"))')"
propose || fail "rollover-propose never succeeded${PROPOSE_ERR:+: $PROPOSE_ERR}"
cand_present || fail "no parked candidate after rollover-propose"
echo "    candidate parked"

header "B2. candidate is AXFR-able on :$REVIEW_PORT without changing the served zone"
pub_serial="$(live_serial "$ZONE")"
pub_rrs="$(dig_at "$LIVE_NAME" "$ZONE" AXFR +noall +answer | awk 'END {print NR+0}')"
cand_rrs="$(review_axfr_count)"
[[ "$cand_rrs" -gt 0 ]] || fail "candidate AXFR on :$REVIEW_PORT returned no records"
dig_at_notsig "$LIVE_NAME" "$ZONE" AXFR -p "$REVIEW_PORT" +noall +answer >"$LIVE_DIR/candidate.axfr"
cand_serial="$(awk '$4=="SOA" {print $7; exit}' "$LIVE_DIR/candidate.axfr")"
echo "    served: serial=$pub_serial rrs=$pub_rrs; candidate: serial=$cand_serial rrs=$cand_rrs"
[[ "$cand_serial" =~ ^[0-9]+$ && "$cand_serial" -gt "$pub_serial" ]] \
  || fail "candidate serial ($cand_serial) should be ahead of served serial ($pub_serial)"
[[ "$(live_serial "$ZONE")" == "$pub_serial" ]] || fail "served serial moved while candidate is parked"
echo "    candidate is a distinct, newer snapshot; served zone untouched"

header "B3. rollover-discard → candidate gone, roll phase unchanged"
live_ctl --quiet rollover-discard "$ZONE" >/dev/null
cand_present && fail "candidate still present after rollover-discard"
[[ "$(live_serial "$ZONE")" == "$pub_serial" ]] || fail "serial changed by discard"
echo "    discarded"

header "B4. a later UPDATE invalidates a parked candidate (commit refuses)"
propose || fail "re-propose failed"
cand_present || fail "no candidate after re-propose"
update_a invalidate 198.51.100.3
if live_ctl --quiet rollover-commit "$ZONE" >/dev/null 2>&1; then
  fail "rollover-commit succeeded on a stale candidate"
fi
echo "    commit refused after UPDATE (candidate invalidated)"
live_ctl --quiet rollover-discard "$ZONE" >/dev/null 2>&1 || true

header "B5. fresh propose → commit promotes the reviewed candidate"
live_ctl --quiet publish "$ZONE" >/dev/null 2>&1 || true
for _ in $(seq 1 10); do
  id3="$(review_ids | head -1)"
  [[ -n "$id3" ]] && live_ctl --quiet review-approve "$id3" >/dev/null 2>&1 || break
done
before_phase="$(live_ctl rollover-status "$ZONE" | python3 -c 'import json,sys; print((json.load(sys.stdin).get("roll") or {}).get("phase"))')"
propose || fail "propose before commit failed"
live_ctl --quiet rollover-commit "$ZONE" >/dev/null || fail "rollover-commit failed on a fresh candidate"
after_phase="$(live_ctl rollover-status "$ZONE" | python3 -c 'import json,sys; print((json.load(sys.stdin).get("roll") or {}).get("phase"))')"
[[ "$after_phase" != "$before_phase" ]] || fail "roll phase did not advance on commit ($before_phase)"
cand_present && fail "candidate still parked after commit"
echo "    commit advanced the roll: $before_phase → $after_phase"
live_ctl --quiet rollover-abort --zone "$ZONE" >/dev/null 2>&1 || true

echo
echo "OK — review gates: hold reject/approve and roll candidate propose/AXFR/discard/invalidate/commit all behaved."
