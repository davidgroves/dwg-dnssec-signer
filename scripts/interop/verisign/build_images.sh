#!/usr/bin/env bash
# Build pinned Verisign MTL Mode images for alg 19 / SigTag lab interop.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
WORKDIR="${DWG_MTL_BUILD_DIR:-$ROOT/tmp/verisign-mtl}"
MTL_TAG=MTLLIB_1_3_3
LDNS_SHA=dab78dd7286e2922ed1ad0fb5141bc5f637438bb
NSD_SHA=a1b7e6262d8e4cfd6062aa5919e9c34b12ddc427
UNBOUND_SHA=c2ba24792aaa93c0f090873a0c856fa4f4666c9f

mkdir -p "$WORKDIR"
clone_pin() {
  local url="$1" dest="$2" rev="$3"
  if [[ ! -d "$dest/.git" ]]; then
    git clone "$url" "$dest"
  fi
  git -C "$dest" fetch --tags origin
  git -C "$dest" checkout --detach "$rev"
}

echo "==> MTL lib $MTL_TAG → pqc_base / pqc_mtl_mode"
clone_pin https://github.com/verisign/MTL.git "$WORKDIR/MTL" "$MTL_TAG"
# Sequential: mtl-mode FROM pqc_base; a parallel bake can start mtl-mode
# against a stale base image that lacks OpenSSL 4.
(cd "$WORKDIR/MTL" && docker compose build pqc-base && docker compose build mtl-mode)

echo "==> mtl-mode-ldns $LDNS_SHA → pqc_ldns:latest"
clone_pin https://github.com/verisign/mtl-mode-ldns.git "$WORKDIR/mtl-mode-ldns" "$LDNS_SHA"
(cd "$WORKDIR/mtl-mode-ldns" && docker compose build)

echo "==> mtl-mode-nsd $NSD_SHA → mtl-nsd:latest"
clone_pin https://github.com/verisign/mtl-mode-nsd.git "$WORKDIR/mtl-mode-nsd" "$NSD_SHA"
(cd "$WORKDIR/mtl-mode-nsd" && docker compose build)

echo "==> mtl-mode-unbound $UNBOUND_SHA → mtl-unbound:latest"
clone_pin https://github.com/verisign/mtl-mode-unbound.git "$WORKDIR/mtl-mode-unbound" "$UNBOUND_SHA"
(cd "$WORKDIR/mtl-mode-unbound" && docker compose build)

echo "Built pqc_ldns:latest mtl-nsd:latest mtl-unbound:latest"
