#!/usr/bin/env bash
# Create a package-repo signing key, store it as a GitHub Actions secret via gh,
# and enable GitHub Pages (Actions / workflow build type).
#
# Usage:
#   ./scripts/setup_pkg_repo_gpg.sh
#   ./scripts/setup_pkg_repo_gpg.sh --force   # replace existing secret
#
# Requires: gh (authenticated with repo admin), gpg
# Does not commit the private key. Writes the public key to stdout and
# optionally pkg/common/pkg-repo-public.asc (safe to commit later if desired).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FORCE=0
WRITE_PUBLIC=1
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --no-write-public) WRITE_PUBLIC=0 ;;
    -h|--help)
      sed -n '2,12p' "$0"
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
need gpg

REPO="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
OWNER="${REPO%%/*}"
NAME="${REPO##*/}"
EMAIL="pkg-repo@${NAME}.github.io"
NAME_REAL="dwg-dnssec-signer package repo"

echo "Repository: ${REPO}"

if gh secret list --repo "$REPO" | awk '{print $1}' | grep -qx 'PKG_REPO_GPG_PRIVATE_KEY'; then
  if [[ "$FORCE" -ne 1 ]]; then
    echo "Secret PKG_REPO_GPG_PRIVATE_KEY already exists."
    echo "Re-run with --force to generate a new key and overwrite the secret."
    echo "(Operators must re-import the new public key after rotation.)"
    # Still ensure Pages is configured.
  else
    echo "Replacing existing PKG_REPO_GPG_PRIVATE_KEY (--force)."
  fi
fi

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
cleanup() { rm -rf "$GNUPGHOME"; }
trap cleanup EXIT

# Unprotected key: GitHub Secrets encrypt at rest; passphrase-less avoids a
# second secret and pinentry issues in Actions.
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key "${NAME_REAL} <${EMAIL}>" ed25519 sign never

KEY_ID="$(gpg --list-secret-keys --with-colons | awk -F: '/^sec:/ {print $5; exit}')"
[[ -n "$KEY_ID" ]] || { echo "failed to create key" >&2; exit 1; }
FPR="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr:/ {print $10; exit}')"

PRIV="$(gpg --batch --export-secret-keys --armor "$KEY_ID")"
PUB="$(gpg --batch --export --armor "$KEY_ID")"

if [[ "$FORCE" -eq 1 ]] || ! gh secret list --repo "$REPO" | awk '{print $1}' | grep -qx 'PKG_REPO_GPG_PRIVATE_KEY'; then
  printf '%s\n' "$PRIV" | gh secret set PKG_REPO_GPG_PRIVATE_KEY --repo "$REPO"
  # Clear any stale passphrase secret (we generate unprotected keys).
  if gh secret list --repo "$REPO" | awk '{print $1}' | grep -qx 'PKG_REPO_GPG_PASSPHRASE'; then
    gh secret delete PKG_REPO_GPG_PASSPHRASE --repo "$REPO" --yes 2>/dev/null || true
  fi
  echo "Set secret PKG_REPO_GPG_PRIVATE_KEY (fingerprint ${FPR})"
else
  echo "Left existing PKG_REPO_GPG_PRIVATE_KEY unchanged."
fi

# Enable / switch Pages to Actions workflow builds.
if gh api "repos/${REPO}/pages" --silent >/dev/null 2>&1; then
  BT="$(gh api "repos/${REPO}/pages" --jq .build_type)"
  if [[ "$BT" != "workflow" ]]; then
    echo "Pages: switching build_type ${BT} → workflow"
    gh api --method PUT "repos/${REPO}/pages" -f build_type=workflow >/dev/null
  else
    echo "Pages: already build_type=workflow"
  fi
else
  echo "Pages: creating site (build_type=workflow)"
  BRANCH="$(gh repo view --json defaultBranchRef -q .defaultBranchRef.name)"
  jq -n --arg branch "$BRANCH" \
    '{build_type:"workflow",source:{branch:$branch,path:"/"}}' \
    | gh api --method POST "repos/${REPO}/pages" --input - >/dev/null
fi

PAGES_URL="https://${OWNER}.github.io/${NAME}/"
echo "Pages URL (after first pages-repo deploy): ${PAGES_URL}"

if [[ "$WRITE_PUBLIC" -eq 1 ]]; then
  mkdir -p "$ROOT/pkg/common"
  printf '%s\n' "$PUB" >"$ROOT/pkg/common/pkg-repo-public.asc"
  echo "Wrote public key: pkg/common/pkg-repo-public.asc"
fi

echo
echo "Public key (also published as ${PAGES_URL}gpg.key after combined Pages deploy):"
printf '%s\n' "$PUB"
echo
echo "Done. Trigger indexes with: gh workflow run pages-repo.yml"
echo "Or wait for the next tag Release (release: published)."
