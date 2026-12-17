#!/usr/bin/env bash
# Build GPG-signed apt + rpm repository indexes for GitHub Pages.
# apt: .debs are mirrored under deb/pool/ with relative Filename (apt cannot
#   use absolute https:// Filenames — it joins URIs+Filename).
# rpm: repodata stays on Pages; package hrefs point at Release download URLs.
#
# Usage:
#   ./scripts/build_pkg_repo.sh <out-dir>
#
# Env:
#   PKG_REPO_GPG_PRIVATE_KEY   — armored private key (required)
#   PKG_REPO_GPG_PASSPHRASE    — optional
#   GITHUB_REPOSITORY          — owner/repo (default: davidgroves/dwg-dnssec-signer)
#   PKG_REPO_MAX_TAGS          — how many recent tags to index (default: 20)
#   PKG_REPO_BASE              — Pages URL (default: https://<owner>.github.io/<repo>)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_ARG="${1:?usage: $0 <out-dir>}"
mkdir -p "$OUT_ARG"
OUT="$(cd "$OUT_ARG" && pwd)"
REPO="${GITHUB_REPOSITORY:-davidgroves/dwg-dnssec-signer}"
MAX_TAGS="${PKG_REPO_MAX_TAGS:-20}"
OWNER="${REPO%%/*}"
NAME="${REPO##*/}"
PAGES_BASE="${PKG_REPO_BASE:-https://${OWNER}.github.io/${NAME}}"
RELEASE_BASE="https://github.com/${REPO}/releases/download"

if [[ -z "${PKG_REPO_GPG_PRIVATE_KEY:-}" ]]; then
  echo "PKG_REPO_GPG_PRIVATE_KEY is required (armored private key)" >&2
  exit 1
fi

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing tool: $1" >&2; exit 1; }; }
need gh
need gpg
need dpkg-scanpackages
need apt-ftparchive
need createrepo_c
need python3
need gzip

WORKDIR="$(mktemp -d)"
GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
cleanup() { rm -rf "$WORKDIR" "$GNUPGHOME"; }
trap 'cleanup' EXIT

printf '%s\n' "$PKG_REPO_GPG_PRIVATE_KEY" | gpg --batch --import
if [[ -n "${PKG_REPO_GPG_PASSPHRASE:-}" ]]; then
  GPG_ARGS=(--batch --yes --pinentry-mode loopback --passphrase "$PKG_REPO_GPG_PASSPHRASE")
else
  GPG_ARGS=(--batch --yes --pinentry-mode loopback)
fi
KEY_ID="$(gpg --list-secret-keys --with-colons | awk -F: '/^sec:/ {print $5; exit}')"
[[ -n "$KEY_ID" ]] || { echo "failed to import GPG secret key" >&2; exit 1; }
gpg --batch --export --armor "$KEY_ID" >"$WORKDIR/gpg.key"

mkdir -p "$WORKDIR/dl" "$OUT"

echo "Collecting up to ${MAX_TAGS} release tags…"
mapfile -t TAGS < <(gh release list --repo "$REPO" --limit "$MAX_TAGS" --json tagName \
  --jq '.[].tagName' | grep -E '^v[0-9]' || true)

write_landing() {
  cp "$WORKDIR/gpg.key" "$OUT/gpg.key"
  # packages.html (not index.html) so merging into the mdBook tree keeps the docs home.
  cat >"$OUT/packages.html" <<EOF
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${NAME} packages</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 46rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
    code, pre { font-family: ui-monospace, monospace; }
    pre { background: #f4f4f5; padding: 1rem; overflow-x: auto; }
  </style>
</head>
<body>
  <h1>${NAME}</h1>
  <p>Signed apt / dnf repository indexes. apt packages are mirrored under <code>deb/pool/</code>; rpm packages download from GitHub Releases.</p>
  <p><a href="gpg.key">GPG public key</a></p>
  <h2>Debian 13 (trixie)</h2>
  <pre>curl -fsSL ${PAGES_BASE}/gpg.key | sudo tee /etc/apt/keyrings/dwg-dnssec-signer.asc &gt;/dev/null
sudo curl -fsSL -o /etc/apt/sources.list.d/dwg-dnssec-signer.sources \\
  ${PAGES_BASE}/dwg-dnssec-signer-trixie.sources
sudo apt update &amp;&amp; sudo apt install dwg-dnssec-signer</pre>
  <h2>Debian Sid</h2>
  <pre>curl -fsSL ${PAGES_BASE}/gpg.key | sudo tee /etc/apt/keyrings/dwg-dnssec-signer.asc &gt;/dev/null
sudo curl -fsSL -o /etc/apt/sources.list.d/dwg-dnssec-signer.sources \\
  ${PAGES_BASE}/dwg-dnssec-signer-sid.sources
sudo apt update &amp;&amp; sudo apt install dwg-dnssec-signer</pre>
  <h2>RHEL / Alma / Rocky 9</h2>
  <pre>sudo curl -fsSL -o /etc/yum.repos.d/dwg-dnssec-signer.repo \\
  ${PAGES_BASE}/dwg-dnssec-signer-el9.repo
sudo dnf install dwg-dnssec-signer</pre>
  <h2>RHEL / Alma / Rocky 10</h2>
  <pre>sudo curl -fsSL -o /etc/yum.repos.d/dwg-dnssec-signer.repo \\
  ${PAGES_BASE}/dwg-dnssec-signer-el10.repo
sudo dnf install dwg-dnssec-signer</pre>
  <p>Units ship disabled. One-shot installs from Release asset URLs still work.</p>
</body>
</html>
EOF
}

if [[ ${#TAGS[@]} -eq 0 ]]; then
  echo "No v* releases found; writing empty landing page."
  write_landing
  exit 0
fi

echo "tags=${#TAGS[@]}: ${TAGS[*]}"
for tag in "${TAGS[@]}"; do
  mkdir -p "$WORKDIR/dl/$tag"
  echo "download $tag"
  if ! gh release download "$tag" --repo "$REPO" --dir "$WORKDIR/dl/$tag" \
      -p '*.deb' -p '*.rpm' --clobber; then
    echo "download $tag: no matching assets or error (continuing)" >&2
  fi
done
echo "downloads done files=$(find "$WORKDIR/dl" -type f | wc -l)"

# --- APT: relative Filename under pool/ ------------------------------------
# apt always joins URIs+Filename; absolute https:// Filenames become
# <URIs>/https://... and 404. Mirror .debs onto Pages. RPM still uses
# absolute hrefs (dnf supports them).
POOL_DIR="$OUT/deb/pool/main/dwg-dnssec-signer"
mkdir -p "$POOL_DIR"
echo "copying debs into pool"
find "$WORKDIR/dl" -type f -name '*.deb' -exec cp -f {} "$POOL_DIR/" \;
echo "pool has $(find "$POOL_DIR" -type f -name '*.deb' | wc -l) debs"

shopt -s nullglob
for suite in trixie sid; do
  for arch in amd64 arm64; do
    pkgdir="$WORKDIR/apt/${suite}/main/binary-${arch}"
    mkdir -p "$pkgdir"
    : >"$pkgdir/Packages"
    found=0
    for deb in "$POOL_DIR"/*.deb; do
      base="$(basename "$deb")"
      [[ "$base" == *"_${arch}.deb" ]] || continue
      [[ "$base" == *"${suite}"* ]] || continue
      rel="pool/main/dwg-dnssec-signer/${base}"
      tmp="$WORKDIR/apt-scan"
      rm -rf "$tmp"
      mkdir -p "$tmp"
      # Use absolute targets: $tmp lives under /tmp, relative site/ paths break.
      ln -sfn "$deb" "$tmp/$base"
      # dpkg-scanpackages may exit non-zero on override warnings; keep going.
      block="$(
        set +e
        set +o pipefail
        dpkg-scanpackages --multiversion "$tmp" /dev/null 2>/dev/null \
          | sed "s|^Filename: .*|Filename: ${rel}|"
      )"
      if [[ -n "$block" ]]; then
        printf '%s\n\n' "$block" >>"$pkgdir/Packages"
        found=1
      fi
    done

    if [[ "$found" -eq 1 ]]; then
      gzip -9n -c "$pkgdir/Packages" >"$pkgdir/Packages.gz"
      echo "apt ${suite}/${arch}: $(grep -c '^Package:' "$pkgdir/Packages" || true) package(s)"
    else
      rm -rf "$pkgdir"
    fi
  done

  if [[ -n "$(find "$WORKDIR/apt/${suite}/main" -name Packages -print -quit 2>/dev/null || true)" ]]; then
    mkdir -p "$OUT/deb/dists/${suite}/main"
    cp -a "$WORKDIR/apt/${suite}/main/." "$OUT/deb/dists/${suite}/main/"
    (
      cd "$OUT/deb/dists/${suite}"
      apt-ftparchive \
        -o "APT::FTPArchive::Release::Origin=${NAME}" \
        -o "APT::FTPArchive::Release::Label=${NAME}" \
        -o "APT::FTPArchive::Release::Suite=${suite}" \
        -o "APT::FTPArchive::Release::Codename=${suite}" \
        -o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
        -o "APT::FTPArchive::Release::Components=main" \
        release . >Release
      gpg "${GPG_ARGS[@]}" --clearsign -o InRelease Release
      gpg "${GPG_ARGS[@]}" -abs -o Release.gpg Release
    )
    cat >"$OUT/dwg-dnssec-signer-${suite}.sources" <<EOF
Types: deb
URIs: ${PAGES_BASE}/deb
Suites: ${suite}
Components: main
Signed-By: /etc/apt/keyrings/dwg-dnssec-signer.asc
EOF
    echo "signed apt suite ${suite}"
  fi
done
shopt -u nullglob

# --- RPM: createrepo then absolute hrefs ---------------------------------
for el in el9 el10; do
  tree="$WORKDIR/rpm/${el}"
  mkdir -p "$tree"
  found=0
  for rpm in "$WORKDIR/dl"/*/*.rpm; do
    [[ -f "$rpm" ]] || continue
    base="$(basename "$rpm")"
    [[ "$base" == *".${el}."* ]] || continue
    tag="$(basename "$(dirname "$rpm")")"
    mkdir -p "$tree/$tag"
    ln -sf "$rpm" "$tree/$tag/$base"
    found=1
  done

  [[ "$found" -eq 1 ]] || continue

  createrepo_c --general-compress-type=gz "$tree"
  python3 "$ROOT/scripts/rewrite_rpm_primary_hrefs.py" "$tree/repodata" "$RELEASE_BASE"
  gpg "${GPG_ARGS[@]}" --detach-sign --armor "$tree/repodata/repomd.xml"
  mkdir -p "$OUT/rpm/${el}"
  cp -a "$tree/repodata" "$OUT/rpm/${el}/"
  cat >"$OUT/dwg-dnssec-signer-${el}.repo" <<EOF
[dwg-dnssec-signer-${el}]
name=dwg-dnssec-signer (${el})
baseurl=${PAGES_BASE}/rpm/${el}/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${PAGES_BASE}/gpg.key
EOF
done

write_landing
echo "OK: repo tree at $OUT"
find "$OUT" -type f | sort | head -n 100
