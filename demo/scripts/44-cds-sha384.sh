#!/usr/bin/env bash
# Rolling lab zone child.veryfastroll. publishes CDS digest type 4 (SHA-384)
# during KSK rolls. dual. stays on the default SHA-256 CDS (digest type 2).
# Requires compose up after bootstrap. CDS is absent between parent-DS rolls.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

need_secret
ZONE="child.veryfastroll."
DEFAULT_ZONE="dual."
DEFAULT_HOST="distribution-dual0"

header "Wait for signed SOA on distribution"
serial=""
for _i in $(seq 1 90); do
  serial="$(dig_at_notsig distribution "$ZONE" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true)"
  if [[ -n "${serial:-}" && "$serial" =~ ^[0-9]+$ ]]; then
    echo "    distribution $ZONE SOA serial=$serial"
    break
  fi
  sleep 1
done
if [[ -z "${serial:-}" ]]; then
  echo "FAIL: distribution never served SOA for $ZONE" >&2
  exit 1
fi

header "Default lab CDS on ${DEFAULT_ZONE} (digest type 2 / SHA-256)"
demo_cds_short=""
for _i in $(seq 1 60); do
  demo_cds_short="$(dig_at_notsig "$DEFAULT_HOST" "$DEFAULT_ZONE" CDS +short 2>/dev/null || true)"
  if [[ -n "${demo_cds_short}" ]]; then
    break
  fi
  sleep 1
done
echo "$demo_cds_short"
demo_types="$(echo "$demo_cds_short" | awk 'NF>=4 {print $3}' | sort -u | tr '\n' ' ')"
echo "    digest types: ${demo_types:-none}"
if ! echo "$demo_cds_short" | awk 'NF>=4 {print $3}' | grep -qx '2'; then
  echo "FAIL: ${DEFAULT_ZONE} CDS should still use digest type 2" >&2
  exit 1
fi
if echo "$demo_cds_short" | awk 'NF>=4 {print $3}' | grep -qx '4'; then
  echo "FAIL: ${DEFAULT_ZONE} CDS unexpectedly published digest type 4" >&2
  exit 1
fi

header "Wait for ${ZONE} CDS during a KSK roll (digest type 4 / SHA-384)"
sha384_cds_short=""
for _i in $(seq 1 120); do
  sha384_cds_short="$(dig_at_notsig distribution "$ZONE" CDS +short 2>/dev/null || true)"
  if [[ -n "${sha384_cds_short}" ]]; then
    echo "    CDS appeared after ${_i}s"
    break
  fi
  sleep 1
done
if [[ -z "${sha384_cds_short}" ]]; then
  echo "FAIL: ${ZONE} never published CDS (KSK roll window)" >&2
  exit 1
fi
sha384_cds="$(dig_at_notsig distribution "$ZONE" CDS +noall +answer)"
echo "$sha384_cds"
sha384_types="$(echo "$sha384_cds_short" | awk 'NF>=4 {print $3}' | sort -u | tr '\n' ' ')"
echo "    digest types: ${sha384_types:-none}"
if ! echo "$sha384_cds_short" | awk 'NF>=4 {print $3}' | grep -qx '4'; then
  echo "FAIL: ${ZONE} CDS missing digest type 4" >&2
  exit 1
fi
if echo "$sha384_cds_short" | awk 'NF>=4 {print $3}' | grep -qx '2'; then
  echo "FAIL: ${ZONE} CDS still published digest type 2 (want SHA-384 only)" >&2
  exit 1
fi

# SHA-384 DS/CDS digest is 48 bytes. dig +short may wrap hex with spaces.
if ! echo "$sha384_cds_short" | awk '
  NF >= 4 {
    digest = $0
    sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+/, "", digest)
    gsub(/[^0-9A-Fa-f]/, "", digest)
    if (length(digest) != 96) exit 1
    found = 1
  }
  END { exit found ? 0 : 1 }
'; then
  echo "FAIL: ${ZONE} CDS digest is not a 96-hex-digit SHA-384 value" >&2
  echo "$sha384_cds_short" >&2
  exit 1
fi

header "Signer AXFR CDS matches distribution"
# Inline signer answers ordinary QUERY for SOA only; inspect CDS via AXFR.
signer_cds="$(dig_at signer "$ZONE" AXFR +noall +answer | awk '$4 == "CDS"')"
echo "$signer_cds"
if [[ -z "${signer_cds}" ]]; then
  echo "FAIL: signer AXFR CDS for ${ZONE} empty (roll may have finished)" >&2
  exit 1
fi
if ! echo "$signer_cds" | awk '$4 == "CDS" {print $7}' | grep -qx '4'; then
  echo "FAIL: signer AXFR CDS for ${ZONE} missing digest type 4" >&2
  exit 1
fi
if echo "$signer_cds" | awk '$4 == "CDS" {print $7}' | grep -qx '2'; then
  echo "FAIL: signer AXFR CDS for ${ZONE} still published digest type 2" >&2
  exit 1
fi

echo
echo "OK — ${ZONE} publishes CDS digest type 4 during KSK rolls; ${DEFAULT_ZONE} remains SHA-256."
