#!/usr/bin/env bash
# Encrypted key store, PKCS#8 sidecar, TPM-sealed KEK, and ctl KeyBundle
# backup/restore against the running compose lab.
#
# Live-state dumps (`ctl backup` / restore) stay in 27-restart-and-backup.sh.
#
# Soft-skip (exit 0) when docker / the lab / the control API is unavailable.
# keystore-tpm. is Linux only and soft-skips when swtpm or the zone is missing.
#
#   ./demo/scripts/45-keystore-keybundle.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

skip() {
  echo "SKIP: $*"
  exit 0
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || skip "docker not on PATH"
need_secret
[[ -f "$DEMO_ROOT/secrets/control.token" ]] || skip "no secrets/control.token (run 00-bootstrap.sh)"
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

serial_of() {
  local host="$1" zone="$2"
  dig_at "$host" "$zone" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true
}

wait_zone() {
  local zone="$1" i s
  for i in $(seq 1 90); do
    s="$(serial_of signer "$zone")"
    if [[ "$s" =~ ^[0-9]+$ ]]; then
      echo "    signer $zone SOA serial=$s"
      return 0
    fi
    sleep 1
  done
  return 1
}

axfr_verify() {
  local zone="$1" apex="${1%.}"
  local out="/tmp/${apex}.signed"
  compose exec -T tools bash -lc \
    "dig @distribution ${zone} AXFR +noall +answer +onesoa > ${out}"
  compose exec -T tools dwg-dnssec-signer verify \
    --zone "$zone" --input "$out" --publication
  compose exec -T tools dnssec-verify -o "$apex" -z -q "$out"
}

compose ps --status running --services 2>/dev/null | grep -qx tools \
  || skip "lab tools container not running (cd demo && docker compose up -d)"
compose ps --status running --services 2>/dev/null | grep -qx signer \
  || skip "signer container not running"
ctl status >/dev/null 2>&1 \
  || skip "control API unreachable on signer:9101 (rebuild: docker compose build signer && docker compose up -d signer)"

header "1. keystore. signs from encrypted keys.redb"
wait_zone keystore. || skip "signer does not serve keystore. (re-run 00-bootstrap.sh and recreate primary/signer/distribution)"
[[ -f "$DEMO_ROOT/keys/keystore.redb" ]] || fail "missing demo/keys/keystore.redb"
[[ -f "$DEMO_ROOT/keys/keystore.kek" ]] || fail "missing demo/keys/keystore.kek"
if grep -a -F "PrivateKey:" "$DEMO_ROOT/keys/keystore.redb" >/dev/null 2>&1; then
  fail "keystore.redb contains plaintext PrivateKey:"
fi
echo "    keys.redb present; no plaintext PrivateKey:"
wait_soa distribution keystore. 1 0 || fail "distribution did not serve keystore."
axfr_verify keystore.
echo "    keystore. AXFR verified"

header "2. pkcs8. signs from Engine: pkcs8 PEM sidecar"
wait_zone pkcs8. || skip "signer does not serve pkcs8. (re-run 00-bootstrap.sh and recreate primary/signer/distribution)"
priv="$(ls "$DEMO_ROOT/keys/pkcs8"/Kpkcs8+*.private 2>/dev/null | head -1 || true)"
[[ -n "$priv" ]] || fail "missing pkcs8 .private"
grep -qiE '^Engine:[[:space:]]*pkcs8' "$priv" || fail "$priv is not Engine: pkcs8"
grep -qiE '^Path:' "$priv" || fail "$priv missing Path: sidecar"
pem="$(ls "$DEMO_ROOT/keys/pkcs8"/Kpkcs8+*.pem 2>/dev/null | head -1 || true)"
[[ -n "$pem" ]] || fail "missing PKCS#8 PEM sidecar"
grep -q "BEGIN PRIVATE KEY" "$pem" || fail "$pem is not a PKCS#8 PEM"
echo "    $priv"
echo "    $pem"
wait_soa distribution pkcs8. 1 0 || fail "distribution did not serve pkcs8."
axfr_verify pkcs8.
echo "    pkcs8. AXFR verified"

header "3. ctl keys-backup / keys-restore (Mode A1 KeyBundle) on keystore."
WORKDIR="/tmp/dwg-lab-keybundle"
compose exec -T signer mkdir -p "$WORKDIR"
compose exec -T signer dwg-dnssec-signer keys gen-transport-key \
  --out-priv "$WORKDIR/op-a.priv" --out-pub "$WORKDIR/op-a.pub"
compose exec -T signer dwg-dnssec-signer keys gen-transport-key \
  --out-priv "$WORKDIR/op-b.priv" --out-pub "$WORKDIR/op-b.pub"
ctl --quiet keys-backup keystore. -o "$WORKDIR/keystore.keys.bundle" --mode a1 \
  --operator-a-pub "$WORKDIR/op-a.pub" --operator-b-pub "$WORKDIR/op-b.pub" \
  || fail "ctl keys-backup failed"
compose exec -T signer grep -q '"version"' "$WORKDIR/keystore.keys.bundle" \
  || fail "KeyBundle missing version"
if compose exec -T signer grep -a -F "PrivateKey:" "$WORKDIR/keystore.keys.bundle" >/dev/null 2>&1; then
  fail "KeyBundle contains plaintext PrivateKey:"
fi
echo "    sealed KeyBundle written (no plaintext PrivateKey:)"

# Restore without credentials must fail; then restore with both operator keys.
if compose exec -T signer dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 \
  --token "$TOKEN" --quiet keys-restore keystore. --bundle "$WORKDIR/keystore.keys.bundle" \
  --mode a1 --replace >/dev/null 2>&1; then
  fail "keys-restore succeeded without operator private keys"
fi
echo "    restore without operator keys refused"
ctl --quiet keys-restore keystore. --bundle "$WORKDIR/keystore.keys.bundle" --mode a1 \
  --operator-a-priv "$WORKDIR/op-a.priv" --operator-b-priv "$WORKDIR/op-b.priv" --replace \
  || fail "ctl keys-restore failed"
wait_zone keystore. || fail "keystore. stopped serving after KeyBundle restore"
axfr_verify keystore.
echo "    KeyBundle restore left keystore. signed"

header "4. PKCS#8 KeyBundle round-trip on pkcs8."
ctl --quiet keys-backup pkcs8. -o "$WORKDIR/pkcs8.keys.bundle" --mode a1 \
  --operator-a-pub "$WORKDIR/op-a.pub" --operator-b-pub "$WORKDIR/op-b.pub" \
  || fail "ctl keys-backup pkcs8. failed"
ctl --quiet keys-restore pkcs8. --bundle "$WORKDIR/pkcs8.keys.bundle" --mode a1 \
  --operator-a-priv "$WORKDIR/op-a.priv" --operator-b-priv "$WORKDIR/op-b.priv" --replace \
  || fail "ctl keys-restore pkcs8. failed"
axfr_verify pkcs8.
echo "    pkcs8. KeyBundle restore left the zone signed"
compose exec -T signer rm -rf "$WORKDIR" >/dev/null 2>&1 || true

header "5. keystore-tpm. unseals kek_tpm against lab swtpm"
if [[ "$(uname -s)" != "Linux" ]]; then
  echo "SKIP keystore-tpm.: TPM-sealed KEK is Linux only; unsupported on macOS"
elif ! compose ps --status running --services 2>/dev/null | grep -qx swtpm; then
  echo "SKIP keystore-tpm.: compose swtpm is not running"
elif [[ ! -f "$DEMO_ROOT/keys/keystore-tpm.kek.tpm" ]]; then
  echo "SKIP keystore-tpm.: missing demo/keys/keystore-tpm.kek.tpm (run 00-bootstrap.sh on Linux)"
else
  wait_zone keystore-tpm. || fail "signer does not serve keystore-tpm."
  [[ -f "$DEMO_ROOT/keys/keystore-tpm.redb" ]] || fail "missing demo/keys/keystore-tpm.redb"
  if grep -a -F "PrivateKey:" "$DEMO_ROOT/keys/keystore-tpm.redb" >/dev/null 2>&1; then
    fail "keystore-tpm.redb contains plaintext PrivateKey:"
  fi
  wait_soa distribution keystore-tpm. 1 0 || fail "distribution did not serve keystore-tpm."
  axfr_verify keystore-tpm.
  echo "    keystore-tpm. AXFR verified (KEK sealed to swtpm)"
  before="$(serial_of signer keystore-tpm.)"
  # swtpm keeps transient SRK / session handles if the previous signer
  # process exits without flushing. Restart the emulator, then the signer,
  # so kek_tpm unseal is not blocked by leftover object contexts.
  compose stop signer >/dev/null 2>&1 || fail "docker compose stop signer failed"
  compose restart swtpm >/dev/null 2>&1 || fail "docker compose restart swtpm failed"
  swtpm_ready=0
  for _ in $(seq 1 30); do
    if bash -c "echo >/dev/tcp/127.0.0.1/2321" 2>/dev/null; then
      swtpm_ready=1
      break
    fi
    sleep 1
  done
  [[ "$swtpm_ready" -eq 1 ]] || fail "lab swtpm did not listen after restart"
  compose start signer >/dev/null 2>&1 || fail "docker compose start signer failed"
  wait_zone keystore-tpm. || fail "keystore-tpm. did not unseal after signer restart"
  after="$(serial_of signer keystore-tpm.)"
  [[ "$after" =~ ^[0-9]+$ ]] && (( after >= before )) \
    || fail "keystore-tpm. serial went backwards across restart (${before} → ${after:-none})"
  echo "    signer restart unsealed kek_tpm; serial ${before} → ${after}"
fi

echo
echo "OK — keystore. (database), pkcs8. (sidecar), KeyBundle backup/restore, and TPM-sealed kek_tpm."
