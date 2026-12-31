# shellcheck shell=bash
# Shared tc helpers for BIND distribution AXFR impairment.
# Each impaired hop has its own BIND slave netns and loop container.

SLOW_XFR_SIGNER_IP="${SLOW_XFR_SIGNER_IP:-10.66.0.20}"
SLOW_XFR_SIDECAR="${SLOW_XFR_SIDECAR:-distribution-slow-impair}"
SLOW_XFR_ZONE="${SLOW_XFR_ZONE:-slow}"
SLOW_XFR_BIND="${SLOW_XFR_BIND:-distribution-slow}"
SLOW_XFR_IFACE="${SLOW_XFR_IFACE:-}"
SLOW_XFR_RATE="${SLOW_XFR_RATE:-}"
SLOW_XFR_BURST="${SLOW_XFR_BURST:-4kb}"
SLOW_XFR_DELAY_MS="${SLOW_XFR_DELAY_MS:-80}"
SLOW_XFR_LOSS="${SLOW_XFR_LOSS:-1%}"
SLOW_XFR_LOSSY="${SLOW_XFR_LOSSY:-50%}"
SLOW_XFR_HIGH_DELAY_MS="${SLOW_XFR_HIGH_DELAY_MS:-1000}"
SLOW_XFR_JITTER_MIN_MS="${SLOW_XFR_JITTER_MIN_MS:-50}"
SLOW_XFR_JITTER_MAX_MS="${SLOW_XFR_JITTER_MAX_MS:-500}"

slow_xfr_impair() {
  # Host scripts exec into the sidecar. The compose loop sets SLOW_XFR_LOCAL=1
  # and runs tc in the shared distribution netns.
  if [[ "${SLOW_XFR_LOCAL:-0}" == "1" ]]; then
    "$@"
  else
    compose exec -T "$SLOW_XFR_SIDECAR" "$@"
  fi
}

slow_xfr_require_sidecar() {
  if [[ "${SLOW_XFR_LOCAL:-0}" == "1" ]]; then
    return 0
  fi
  if ! compose ps --status running --services 2>/dev/null | grep -qx "$SLOW_XFR_SIDECAR"; then
    echo "$SLOW_XFR_SIDECAR is not running; docker compose --profile impair up -d $SLOW_XFR_SIDECAR" >&2
    echo "(not started by default with docker-compose.amd64.yml / macOS: needs the ifb kernel module)" >&2
    exit 1
  fi
}

# Host on/off scripts own the impairment profile. Stop the default compose
# loop first so it does not keep retransferring under a replaced profile.
slow_xfr_stop_compose_loop() {
  if [[ "${SLOW_XFR_LOCAL:-0}" == "1" ]]; then
    return 0
  fi
  local svc="${1:-}"
  if [[ -z "$svc" ]]; then
    svc="${SLOW_XFR_ZONE}-xfr"
    [[ "$SLOW_XFR_ZONE" == "slow" ]] && svc="slow-xfr"
  fi
  if compose ps --status running --services 2>/dev/null | grep -qx "$svc"; then
    compose stop "$svc" >/dev/null
  fi
}

slow_xfr_stop_all_compose_loops() {
  local svc
  for svc in slow-xfr lossy-xfr highlatency-xfr jittery-xfr; do
    slow_xfr_stop_compose_loop "$svc"
  done
}

slow_xfr_detect_iface() {
  if [[ -n "$SLOW_XFR_IFACE" ]]; then
    echo "$SLOW_XFR_IFACE"
    return 0
  fi
  slow_xfr_impair sh -c "ip -o route show default | awk '{print \$5; exit}'"
}

slow_xfr_clear() {
  local iface="$1"
  slow_xfr_impair sh -c "
    tc qdisc del dev '$iface' root 2>/dev/null || true
    tc qdisc del dev '$iface' ingress 2>/dev/null || true
    tc qdisc del dev ifb0 root 2>/dev/null || true
    ip link del ifb0 2>/dev/null || true
  "
}

slow_xfr_ensure_ifb() {
  local iface="$1"
  if ! slow_xfr_impair sh -c 'ip link add ifb0 type ifb 2>/dev/null || ip link show ifb0 >/dev/null'; then
    echo "cannot create ifb0; load kernel modules ifb act_mirred sch_ingress on the host" >&2
    exit 1
  fi
  slow_xfr_impair ip link set ifb0 up
  slow_xfr_impair tc qdisc replace dev "$iface" handle ffff: ingress
  slow_xfr_impair tc filter replace dev "$iface" parent ffff: protocol ip u32 \
    match ip src "${SLOW_XFR_SIGNER_IP}/32" \
    match ip protocol 6 0xff \
    match ip sport 53 0xffff \
    action mirred egress redirect dev ifb0
}

slow_xfr_shape_ifb() {
  # slow_xfr_shape_ifb <rate-or-empty> <netem-args...>
  local rate="$1"
  shift
  local netem=("$@")
  slow_xfr_impair tc qdisc del dev ifb0 root 2>/dev/null || true
  if [[ -n "$rate" && ${#netem[@]} -gt 0 ]]; then
    slow_xfr_impair tc qdisc add dev ifb0 root handle 1: htb default 10
    slow_xfr_impair tc class add dev ifb0 parent 1: classid 1:10 htb rate "$rate" burst "$SLOW_XFR_BURST"
    slow_xfr_impair tc qdisc add dev ifb0 parent 1:10 handle 10: netem "${netem[@]}"
  elif [[ -n "$rate" ]]; then
    slow_xfr_impair tc qdisc add dev ifb0 root handle 1: tbf rate "$rate" burst "$SLOW_XFR_BURST" latency 400ms
  elif [[ ${#netem[@]} -gt 0 ]]; then
    slow_xfr_impair tc qdisc add dev ifb0 root handle 1: netem "${netem[@]}"
  else
    echo "slow_xfr_shape_ifb needs a rate and/or netem args" >&2
    exit 1
  fi
}

slow_xfr_shape_egress() {
  # Delay/loss on ACKs toward the signer so TCP_INFO RTT/loss move.
  local iface="$1"
  shift
  local netem=("$@")
  slow_xfr_impair tc qdisc del dev "$iface" root 2>/dev/null || true
  if [[ ${#netem[@]} -eq 0 ]]; then
    return 0
  fi
  slow_xfr_impair tc qdisc add dev "$iface" root handle 1: htb default 10
  slow_xfr_impair tc class add dev "$iface" parent 1: classid 1:10 htb rate 1gbit
  slow_xfr_impair tc class add dev "$iface" parent 1: classid 1:20 htb rate 1gbit
  slow_xfr_impair tc qdisc add dev "$iface" parent 1:20 handle 20: netem "${netem[@]}"
  slow_xfr_impair tc filter add dev "$iface" protocol ip parent 1: prio 1 u32 \
    match ip dst "${SLOW_XFR_SIGNER_IP}/32" \
    match ip protocol 6 0xff \
    match ip dport 53 0xffff \
    flowid 1:20
}

slow_xfr_default_rate() {
  if [[ -n "$SLOW_XFR_RATE" ]]; then
    echo "$SLOW_XFR_RATE"
    return 0
  fi
  # ~30s for the signed slow. AXFR on this lab; override with SLOW_XFR_RATE.
  echo "64kbit"
}

slow_xfr_apply() {
  local profile="$1"
  local iface rate
  slow_xfr_require_sidecar
  iface="$(slow_xfr_detect_iface)"
  [[ -n "$iface" ]] || {
    echo "could not detect distribution interface" >&2
    exit 1
  }
  slow_xfr_clear "$iface"
  case "$profile" in
    off)
      echo "cleared impairment on $iface"
      return 0
      ;;
    slow30)
      slow_xfr_ensure_ifb "$iface"
      rate="$(slow_xfr_default_rate)"
      slow_xfr_shape_ifb "$rate"
      echo "profile slow30 on $iface ifb0 rate=$rate burst=$SLOW_XFR_BURST"
      ;;
    latency)
      slow_xfr_ensure_ifb "$iface"
      slow_xfr_shape_ifb "" delay "${SLOW_XFR_DELAY_MS}ms"
      slow_xfr_shape_egress "$iface" delay "${SLOW_XFR_DELAY_MS}ms"
      echo "profile latency on $iface delay=${SLOW_XFR_DELAY_MS}ms"
      ;;
    loss)
      slow_xfr_ensure_ifb "$iface"
      slow_xfr_shape_ifb "" delay 40ms loss "$SLOW_XFR_LOSS"
      slow_xfr_shape_egress "$iface" delay 40ms loss "$SLOW_XFR_LOSS"
      echo "profile loss on $iface delay=40ms loss=$SLOW_XFR_LOSS"
      ;;
    wan)
      slow_xfr_ensure_ifb "$iface"
      rate="$(slow_xfr_default_rate)"
      slow_xfr_shape_ifb "$rate" delay "${SLOW_XFR_DELAY_MS}ms" loss "$SLOW_XFR_LOSS"
      slow_xfr_shape_egress "$iface" delay "${SLOW_XFR_DELAY_MS}ms" loss "$SLOW_XFR_LOSS"
      echo "profile wan on $iface rate=$rate delay=${SLOW_XFR_DELAY_MS}ms loss=$SLOW_XFR_LOSS"
      ;;
    lossy)
      # Drop AXFR payload toward BIND. Leave ACKs intact so 50% loss can
      # still complete; TCP retransmits still show on the signer charts.
      slow_xfr_ensure_ifb "$iface"
      slow_xfr_shape_ifb "" loss "$SLOW_XFR_LOSSY"
      echo "profile lossy on $iface loss=$SLOW_XFR_LOSSY"
      ;;
    highlatency)
      slow_xfr_ensure_ifb "$iface"
      rate="${SLOW_XFR_RATE}"
      slow_xfr_shape_ifb "$rate" delay "${SLOW_XFR_HIGH_DELAY_MS}ms" limit 10000
      slow_xfr_shape_egress "$iface" delay "${SLOW_XFR_HIGH_DELAY_MS}ms" limit 10000
      echo "profile highlatency on $iface delay=${SLOW_XFR_HIGH_DELAY_MS}ms${rate:+ rate=$rate}"
      ;;
    jittery)
      local jmin jmax jmid jspread
      jmin="$SLOW_XFR_JITTER_MIN_MS"
      jmax="$SLOW_XFR_JITTER_MAX_MS"
      if ! [[ "$jmin" =~ ^[0-9]+$ && "$jmax" =~ ^[0-9]+$ ]] || (( jmax <= jmin )); then
        echo "SLOW_XFR_JITTER_MIN_MS/MAX_MS must be whole milliseconds with max > min" >&2
        exit 1
      fi
      # netem delay TIME JITTER is TIME ± JITTER, so midpoint ± half-span.
      jmid=$(( (jmin + jmax) / 2 ))
      jspread=$(( (jmax - jmin) / 2 ))
      rate="${SLOW_XFR_RATE}"
      slow_xfr_ensure_ifb "$iface"
      slow_xfr_shape_ifb "$rate" delay "${jmid}ms" "${jspread}ms" limit 10000
      slow_xfr_shape_egress "$iface" delay "${jmid}ms" "${jspread}ms" limit 10000
      echo "profile jittery on $iface delay=${jmin}ms..${jmax}ms${rate:+ rate=$rate}"
      ;;
    *)
      echo "usage: slow-xfr-on.sh [slow30|latency|loss|wan|lossy|highlatency|jittery] [--loop]" >&2
      exit 1
      ;;
  esac
}
