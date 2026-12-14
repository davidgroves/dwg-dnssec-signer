#!/usr/bin/env bash
# Soft-reload smoke: change [[zones.apex_txt]] template → ctl reload → publish → dig TXT.
# example.com is periodic+ZONEMD, so dig sees the published view until ctl publish.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

need_secret
ZONE="example.com."
CFG="$DEMO_ROOT/config/signer/inline.toml"
TOKEN_FILE="$DEMO_ROOT/secrets/control.token"
if [[ ! -f "$TOKEN_FILE" ]]; then
  echo "missing $TOKEN_FILE — run ./scripts/00-bootstrap.sh first" >&2
  exit 1
fi
TOKEN="$(tr -d '\n' <"$TOKEN_FILE")"

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

marker="reload-$(date +%s)"
backup="$(mktemp)"
trap 'mv -f "$backup" "$CFG" 2>/dev/null || true' EXIT
cp "$CFG" "$backup"

header "Baseline apex TXT (unsigned serial annotation)"
wait_soa signer "$ZONE" 1 1
unsigned="$(ctl zone "$ZONE" 2>/dev/null | sed -n 's/.*"working_serial"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -1 || true)"
# Prefer the annotation itself as ground truth for the unsigned serial.
txt0="$(dig_at signer "$ZONE" TXT +short || true)"
echo "    published TXT before reload: $txt0"
if ! echo "$txt0" | grep -q '#Unsigned_Serial:'; then
  echo "expected baseline #Unsigned_Serial apex TXT (is the lab on v0.2.5+ config?)" >&2
  exit 1
fi
serial="$(echo "$txt0" | sed -n 's/.*"\?#Unsigned_Serial: \([0-9][0-9]*\).*/\1/p' | head -1)"
if [[ -z "$serial" ]]; then
  # dig +short may return "\"#Unsigned_Serial: N\""
  serial="$(echo "$txt0" | grep -oE '[0-9]+' | head -1)"
fi
echo "    unsigned serial from TXT=$serial (ctl working_serial=${unsigned:-?})"

header "Patch example.com apex_txt template on host config"
# Insert a unique marker into the first example.com [[zones.apex_txt]] template only.
python3 - "$CFG" "$marker" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
marker = sys.argv[2]
text = path.read_text()
needle = 'name = "example.com."'
i = text.find(needle)
if i < 0:
    sys.exit("example.com. zone missing from inline.toml")
# Find the apex_txt template for this zone (next match after the zone name).
rest = text[i:]
old = 'template = "#Unsigned_Serial: {serial}"'
j = rest.find(old)
if j < 0:
    sys.exit("example.com apex_txt template not found")
# Bound search to this zone: stop at next [[zones]] if present before template.
next_zone = rest.find("\n[[zones]]", 1)
if next_zone != -1 and next_zone < j:
    sys.exit("apex_txt template is not under example.com.")
new = f'template = "#Unsigned_Serial: {{serial}} ({marker})"'
path.write_text(text[: i + j] + new + text[i + j + len(old) :])
print(f"    patched template with marker={marker}")
PY

header "ctl reload (soft) + publish"
ctl reload
# Working store updates immediately; published view needs an explicit publish
# under periodic mode (same caveat as script 03 / 09).
ctl publish "$ZONE"
sleep 1

header "Confirm published TXT keeps unsigned serial and shows reload marker"
txt1="$(dig_at signer "$ZONE" TXT +short)"
echo "    published TXT after reload: $txt1"
if ! echo "$txt1" | grep -q "#Unsigned_Serial: ${serial}"; then
  echo "expected serial $serial preserved across soft reload (got: $txt1)" >&2
  exit 1
fi
if ! echo "$txt1" | grep -q "$marker"; then
  echo "expected reload marker $marker in apex TXT (got: $txt1)" >&2
  exit 1
fi

if curl -fsS "http://127.0.0.1:${SIGNER_METRICS_PORT:-19100}/metrics" 2>/dev/null \
  | grep -q 'inline_apex_txt_rewrites_total\|inline_unsigned_soa_serial'; then
  echo "    metrics expose apex_txt / unsigned_soa_serial"
else
  echo "warning: metrics scrape missing apex_txt counters (continuing)" >&2
fi

# Restore config and reload so the lab is left clean (trap also restores file).
header "Restore original template + reload"
mv -f "$backup" "$CFG"
trap - EXIT
ctl reload
ctl publish "$ZONE" >/dev/null 2>&1 || true

echo
echo "OK — soft reload rewrote apex TXT with unsigned serial $serial and marker $marker."
