#!/usr/bin/env bash
# Install a built .deb or .rpm in a fresh container and sanity-check contents.
#
# Usage:
#   ./scripts/smoke_package_install.sh deb <image> <path-to.deb> <version-tag>
#   ./scripts/smoke_package_install.sh rpm <image> <path-to.rpm> <version-tag>
set -euo pipefail

KIND="${1:?}"
IMAGE="${2:?}"
PKG="${3:?}"
TAG="${4:?}"
PKG_ABS="$(cd "$(dirname "$PKG")" && pwd)/$(basename "$PKG")"
if [[ "$KIND" == "deb" ]]; then
  MOUNT_DEST=/tmp/pkg.deb
else
  MOUNT_DEST=/tmp/pkg.rpm
fi

docker run --rm \
  -v "$PKG_ABS:${MOUNT_DEST}:ro" \
  -e "EXPECT_TAG=$TAG" \
  -e "KIND=$KIND" \
  -e "MOUNT_DEST=$MOUNT_DEST" \
  "$IMAGE" \
  bash -lc '
set -euo pipefail
if [[ "$KIND" == "deb" ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y --no-install-recommends ca-certificates
  apt-get install -y "$MOUNT_DEST"
else
  dnf -y install "$MOUNT_DEST"
fi

for bin in dwg-dnssec-signer dwg-dnssec-signer-inline dwg-dnssec-parent-agent; do
  command -v "$bin"
  out="$("$bin" --version)"
  echo "$out"
  grep -F "$EXPECT_TAG" <<<"$out"
done

man_ok() {
  local n="$1"
  [[ -f "/usr/share/man/man1/${n}.1" || -f "/usr/share/man/man1/${n}.1.gz" ]]
}
man_ok dwg-dnssec-signer
man_ok dwg-dnssec-signer-inline
man_ok dwg-dnssec-parent-agent
test -f /usr/lib/systemd/system/dwg-dnssec-signer-inline.service
test -f /usr/lib/systemd/system/dwg-dnssec-parent-agent.service
test -f /etc/dwg-dnssec-signer/inline.toml
grep -q "disable dwg-dnssec-signer-inline.service" /usr/lib/systemd/system-preset/50-dwg-dnssec-signer.preset
grep -q "disable dwg-dnssec-parent-agent.service" /usr/lib/systemd/system-preset/50-dwg-dnssec-signer.preset
echo "smoke OK"
'
