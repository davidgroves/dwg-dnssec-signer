#!/usr/bin/env bash
# One-time Homebrew tap bootstrap for dwg-dnssec-signer.
#
# Usage:
#   ./scripts/setup_homebrew_tap.sh
#   ./scripts/setup_homebrew_tap.sh --force-secret   # overwrite HOMEBREW_TAP_TOKEN
#
# Creates <owner>/homebrew-tap if missing, seeds Formula via
# update_homebrew_formula.sh, and sets HOMEBREW_TAP_TOKEN on the product repo
# from the current `gh` auth token (prefer a fine-grained PAT scoped to the
# tap when rotating).
#
# Requires: gh (authenticated), git, curl, sha256sum, python3
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FORCE_SECRET=0
for arg in "$@"; do
  case "$arg" in
    --force-secret) FORCE_SECRET=1 ;;
    -h|--help)
      sed -n '2,16p' "$0"
      exit 0
      ;;
    *)
      echo "unknown arg: $arg" >&2
      exit 2
      ;;
  esac
done

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing: $1" >&2; exit 1; }; }
need gh
need git

PRODUCT_REPO="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
OWNER="${PRODUCT_REPO%%/*}"
TAP_REPO="${OWNER}/homebrew-tap"

echo "Product: ${PRODUCT_REPO}"
echo "Tap:     ${TAP_REPO}"

if gh repo view "$TAP_REPO" >/dev/null 2>&1; then
  echo "Tap repo already exists."
else
  echo "Creating public ${TAP_REPO}…"
  gh repo create "$TAP_REPO" --public \
    --description "Homebrew tap for dwg-dnssec-signer (formula bumped by release CI)" \
    --clone=false
fi

WORKDIR="$(mktemp -d)"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

CLONE_URL="https://github.com/${TAP_REPO}.git"
# Prefer HTTPS with current gh credentials for the seed push.
gh auth setup-git >/dev/null 2>&1 || true
git clone --depth 1 "$CLONE_URL" "${WORKDIR}/tap" 2>/dev/null \
  || {
    # Empty repo has no default branch yet.
    mkdir -p "${WORKDIR}/tap"
    git -C "${WORKDIR}/tap" init -b main
    git -C "${WORKDIR}/tap" remote add origin "$CLONE_URL"
  }

mkdir -p "${WORKDIR}/tap/Formula"
if [[ ! -f "${WORKDIR}/tap/README.md" ]]; then
  cat >"${WORKDIR}/tap/README.md" <<EOF
# homebrew-tap

Homebrew tap for [\`dwg-dnssec-signer\`](https://github.com/${PRODUCT_REPO}).

## Install (Apple Silicon)

\`\`\`bash
brew install ${OWNER}/tap/dwg-dnssec-signer
\`\`\`

Installs \`dwg-dnssec-signer\`, \`dwg-dnssec-signer-inline\`, and
\`dwg-dnssec-parent-agent\` from the macOS aarch64 GitHub Release tarball.

The formula is rewritten automatically on each product Release by
[\`homebrew-tap.yml\`](https://github.com/${PRODUCT_REPO}/blob/main/.github/workflows/homebrew-tap.yml)
in the product repository. Do not hand-edit \`sha256\` / \`version\` here unless
CI is broken — re-run that workflow instead.
EOF
fi

export HOMEBREW_TAP_DIR="${WORKDIR}/tap"
export GITHUB_REPOSITORY="$PRODUCT_REPO"
chmod +x "${ROOT}/scripts/update_homebrew_formula.sh"
"${ROOT}/scripts/update_homebrew_formula.sh"

git -C "${WORKDIR}/tap" add Formula/dwg-dnssec-signer.rb README.md
if git -C "${WORKDIR}/tap" diff --cached --quiet 2>/dev/null \
  && git -C "${WORKDIR}/tap" rev-parse HEAD >/dev/null 2>&1; then
  echo "Tap already seeded; no commit."
else
  git -C "${WORKDIR}/tap" config user.name "dwg-dnssec-signer-release"
  git -C "${WORKDIR}/tap" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
  # Empty repo: ensure we have something to commit.
  git -C "${WORKDIR}/tap" add -A
  if ! git -C "${WORKDIR}/tap" diff --cached --quiet; then
    git -C "${WORKDIR}/tap" commit -m "Seed dwg-dnssec-signer formula"
  fi
  git -C "${WORKDIR}/tap" push -u origin HEAD:main
  echo "Pushed seed to ${TAP_REPO}"
fi

SECRET_EXISTS=0
if gh secret list --repo "$PRODUCT_REPO" | awk '{print $1}' | grep -qx 'HOMEBREW_TAP_TOKEN'; then
  SECRET_EXISTS=1
fi

if [[ "$SECRET_EXISTS" -eq 1 && "$FORCE_SECRET" -ne 1 ]]; then
  echo "Secret HOMEBREW_TAP_TOKEN already exists on ${PRODUCT_REPO}."
  echo "Re-run with --force-secret to overwrite from the current gh token."
else
  echo "Setting HOMEBREW_TAP_TOKEN on ${PRODUCT_REPO} from \`gh auth token\`…"
  echo "Prefer a fine-grained PAT with contents:write only on ${TAP_REPO} when rotating."
  gh auth token | gh secret set HOMEBREW_TAP_TOKEN --repo "$PRODUCT_REPO"
  echo "HOMEBREW_TAP_TOKEN set."
fi

echo
echo "Done. Optional smoke:"
echo "  gh workflow run homebrew-tap.yml --repo ${PRODUCT_REPO}"
echo "  brew install ${OWNER}/tap/dwg-dnssec-signer"
