#!/usr/bin/env bash
# Provision an ECDSA P-256 CSK for tpm. in the lab swtpm (Engine: tpm).
# Linux only. TPM DNSSEC signing is unsupported on macOS.
#
# Lab TPM is swtpm, not the host firmware TPM. Wrapped blobs live in
# demo/keys/tpm/*.tpm and only this emulator can load them.
#
# Safe to re-run: keeps an existing Ktpm+013+* pair.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
HSM="$DEMO/hsm"
KEYS="$DEMO/keys/tpm"
ZONE="tpm."
HOST_TCTI="${TPM_HOST_TCTI:-swtpm:host=127.0.0.1,port=2321}"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "SKIP tpm.: TPM signing is Linux only; unsupported on macOS" >&2
  exit 0
fi

command -v docker >/dev/null || {
  echo "docker not on PATH (needed for lab swtpm / zone tpm.)" >&2
  exit 1
}

mkdir -p "$HSM/tpm" "$KEYS"

# Host-facing config for this script (published compose port).
cat >"$HSM/tpm-host.toml" <<EOF
[[tpm]]
id = "swtpm"
tcti = "$HOST_TCTI"
EOF

# Container-facing config is inlined in demo/config/signer/inline.toml
# ([[hsm.tpm]] tcti = "swtpm:host=swtpm,port=2321").

if (cd "$DEMO" && docker compose ps --status running --services 2>/dev/null | grep -qx swtpm); then
  echo "==> compose swtpm already running"
else
  (cd "$DEMO" && docker compose up -d --build swtpm)
fi

echo "==> Waiting for lab swtpm on 127.0.0.1:2321"
ready=0
for _ in $(seq 1 60); do
  if bash -c "echo >/dev/tcp/127.0.0.1/2321" 2>/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" -ne 1 ]]; then
  echo "lab swtpm did not listen on 127.0.0.1:2321" >&2
  exit 1
fi

# Drop leftover file-backed keys if someone ran a generic keygen here.
shopt -s nullglob
for f in "$KEYS"/Ktpm+015+*; do
  echo "    removing file key $f"
  rm -f "$f"
done
shopt -u nullglob

if compgen -G "$KEYS/Ktpm+013+*" >/dev/null 2>&1; then
  echo "==> TPM CSK already present under $KEYS (keep)"
else
  echo "==> Provisioning swtpm CSK for $ZONE"
  (cd "$ROOT" && cargo run --quiet --features hsm,tpm -- keygen \
    --zone "$ZONE" \
    --algorithm 13 \
    --role csk \
    --engine tpm \
    --hsm-server swtpm \
    --hsm-config "$HSM/tpm-host.toml" \
    --out-dir "$KEYS")
fi

echo "==> TPM ready"
echo "    Zone: tpm. (Engine: tpm / Server: swtpm)"
echo "    Linux only; unsupported on macOS"
echo "    Rollover: ctl rollover-start tpm. --method csk"
echo "    Docs: demo/config/hsm/README.md"
