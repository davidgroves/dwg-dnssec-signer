#!/usr/bin/env bash
# Helpers for Phase 5 scripts that start a throwaway `dwg-dnssec-signer-inline`
# next to the lab signer (same image + compose network, own container + zone).
# Sourced by 19 / 20 / 24 after lib.sh. Nothing here touches inline.toml, bootstrap,
# primary, or distribution — the throwaway daemon bootstraps a local zonefile and
# is reachable from `tools` as @$LIVE_NAME (TSIG xfer.lab., UPDATE from 10.66.0.0/24).
# shellcheck disable=SC2034

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

skip() {
  echo
  echo "SKIP: $*"
  exit 0
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

live_init() {
  # live_init <tag> — resolve lab image/network; soft-skip if the lab is down.
  LIVE_TAG="$1"
  LIVE_NAME="dwg-lab-live-${LIVE_TAG}"
  LIVE_DIR="$DEMO_ROOT/tmp/live/${LIVE_TAG}"
  LIVE_UID="$(id -u):$(id -g)"
  LIVE_STARTED=0
  need_secret
  command -v docker >/dev/null 2>&1 || skip "docker not on PATH"
  local sid
  sid="$(compose ps -q signer 2>/dev/null | head -1 || true)"
  [[ -n "$sid" ]] || skip "lab signer is not running (cd demo && docker compose up -d)"
  compose ps --status running --services 2>/dev/null | grep -qx tools \
    || skip "tools container is not running (cd demo && docker compose up -d)"
  LIVE_IMAGE="$(docker inspect "$sid" --format '{{.Config.Image}}')"
  LIVE_NET="$(docker inspect "$sid" --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' | awk '{print $1}')"
  [[ -n "$LIVE_IMAGE" && -n "$LIVE_NET" ]] || skip "could not resolve signer image / network"
  LIVE_TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"
  rm -rf "$LIVE_DIR"
  mkdir -p "$LIVE_DIR/keys"
  trap live_cleanup EXIT
}

live_cleanup() {
  local rc=$?
  if [[ "$LIVE_STARTED" == "1" ]]; then
    if [[ "$rc" -ne 0 ]]; then
      echo "--- last daemon log lines ($LIVE_NAME)" >&2
      docker logs --tail 25 "$LIVE_NAME" >&2 2>&1 || true
    fi
    if [[ "${LIVE_KEEP:-0}" != "1" ]]; then
      docker rm -f "$LIVE_NAME" >/dev/null 2>&1 || true
    else
      echo "    LIVE_KEEP=1: container $LIVE_NAME left running"
    fi
  fi
  return "$rc"
}

live_offline() {
  # Run the offline `dwg-dnssec-signer` from the lab image with $LIVE_DIR at /work.
  docker run --rm --user "$LIVE_UID" -v "$LIVE_DIR:/work" \
    --entrypoint dwg-dnssec-signer "$LIVE_IMAGE" "$@"
}

live_keygen() {
  # live_keygen <zone> <algorithm> [role=csk] — key files under /work/keys/<zone-no-dot>.
  local zone="$1" alg="$2" role="${3:-csk}"
  mkdir -p "$LIVE_DIR/keys/${zone%.}"
  live_offline keygen --zone "$zone" --algorithm "$alg" --role "$role" \
    --out-dir "/work/keys/${zone%.}" >/dev/null
}

live_write_zone() {
  # live_write_zone <zone> — small fixture (apex, glue-less NS, A/AAAA/TXT, insecure delegation).
  local zone="$1"
  cat >"$LIVE_DIR/zone.zone" <<EOF
${zone} 3600 IN SOA ns.${zone} admin.${zone} 1 7200 3600 1209600 3600
${zone} 3600 IN NS ns.${zone}
ns.${zone} 3600 IN A 192.0.2.53
www.${zone} 300 IN A 192.0.2.80
www.${zone} 300 IN AAAA 2001:db8::80
txt.${zone} 300 IN TXT "live lab"
sub.${zone} 3600 IN NS ns.sub.${zone}
ns.sub.${zone} 3600 IN A 192.0.2.99
EOF
}

live_write_config() {
  # live_write_config <zone> — standard daemon header; extra zone tables on stdin
  # ([zones.denial], [zones.signing], [zones.review], …). Extra [daemon] keys (e.g.
  # review_listen) go in $LIVE_DAEMON_EXTRA. Override metrics with
  # $LIVE_METRICS_LISTEN (default empty = metrics off). Do not also set
  # metrics_listen in LIVE_DAEMON_EXTRA — TOML rejects duplicate keys.
  local zone="$1" extra
  extra="$(cat)"
  cat >"$LIVE_DIR/inline.toml" <<EOF
version = 1

[daemon]
listen = "0.0.0.0:53"
listen_udp = true
log_level = "info"
log_format = "json"
metrics_listen = "${LIVE_METRICS_LISTEN:-}"
control_listen = "0.0.0.0:9101"
control_token_file = "/secrets/control.token"
${LIVE_DAEMON_EXTRA:-}

[paths]
keys_root = "/work/keys"

[[tsig.keys]]
name = "xfer.lab."
algorithm = "hmac-sha512"
secret_file = "/secrets/xfer.b64"

[[zones]]
name = "${zone}"
key_dir = "/work/keys/${zone%.}"
bootstrap = "/work/zone.zone"
[zones.listen]
tsig = ["xfer.lab."]
tsig_required = true
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
allow_update = ["10.66.0.0/24", "127.0.0.1", "::1"]
allow_notify = ["10.66.0.0/24", "127.0.0.1", "::1"]
${extra}
EOF
}

live_start() {
  # live_start <zone> — start the daemon and wait until it answers SOA.
  local zone="$1"
  docker rm -f "$LIVE_NAME" >/dev/null 2>&1 || true
  docker run -d --name "$LIVE_NAME" --network "$LIVE_NET" --network-alias "$LIVE_NAME" \
    --user "$LIVE_UID" -v "$LIVE_DIR:/work" -v "$DEMO_ROOT/secrets:/secrets:ro" \
    "$LIVE_IMAGE" serve --config /work/inline.toml --listen 0.0.0.0:53 >/dev/null
  LIVE_STARTED=1
  wait_soa "$LIVE_NAME" "$zone" 1 1 || fail "throwaway daemon did not answer SOA for $zone"
}

live_ctl() {
  docker exec "$LIVE_NAME" dwg-dnssec-signer-inline ctl \
    --url http://127.0.0.1:9101 --token "$LIVE_TOKEN" "$@"
}

live_serial() {
  # live_serial <zone>
  dig_at "$LIVE_NAME" "$1" SOA +short 2>/dev/null | awk '{print $3}' | head -1
}

live_axfr() {
  # live_axfr <zone> <outfile> — presentation-format AXFR (answer section only).
  dig_at "$LIVE_NAME" "$1" AXFR +noall +answer >"$2"
  [[ -s "$2" ]] || fail "empty AXFR for $1 from $LIVE_NAME"
}

live_dnskey_algs() {
  # live_dnskey_algs <axfr-file> <zone> → unique DNSKEY algorithm numbers
  awk -v z="$2" 'tolower($1)==z && $4=="DNSKEY" {print $7}' "$1" | sort -u | tr '\n' ' ' | sed 's/ $//'
}

live_rrsig_bad() {
  # live_rrsig_bad <axfr-file> <alg> → count of RRSIGs not using <alg>
  awk -v a="$2" '$4=="RRSIG" && $6!=a {c++} END {print c+0}' "$1"
}

live_rrsig_count() {
  awk '$4=="RRSIG" {c++} END {print c+0}' "$1"
}

live_intree_verify() {
  # live_intree_verify <zone> <axfr-file-basename-in-LIVE_DIR>
  # Trust anchor = DS of the zone's KSK/CSK computed with the offline tool.
  local zone="$1" file="$2" base ds_ok=0
  for f in "$LIVE_DIR/keys/${zone%.}"/K*.key; do
    grep -q ' 257 ' "$f" || continue
    base="/work/keys/${zone%.}/$(basename "${f%.key}")"
    live_offline ds --key "$base" >"$LIVE_DIR/trust.ds"
    ds_ok=1
    break
  done
  [[ "$ds_ok" == "1" ]] || fail "no KSK/CSK key file found for $zone"
  rm -rf "$LIVE_DIR/tmp-verify"
  live_offline verify --zone "$zone" --input "/work/$file" --trust-anchor /work/trust.ds \
    --memory-limit 64M --tmpdir /work/tmp-verify >/dev/null
}

bind_version_ge() {
  # bind_version_ge <min e.g. 9.21.28> — true if tools dnssec-verify is at least <min>.
  local want="$1" have
  have="$(tools dnssec-verify -V 2>&1 | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
  [[ -n "$have" ]] || return 1
  echo "    tools dnssec-verify version: $have (need >= $want)"
  [[ "$(printf '%s\n%s\n' "$want" "$have" | sort -V | head -1)" == "$want" ]]
}

bind_verify_file() {
  # bind_verify_file <zone> <file under demo/zones/ in tools:/zones>
  tools dnssec-verify -o "${1%.}" -z -q "/zones/$2"
}
