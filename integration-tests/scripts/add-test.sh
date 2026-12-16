#!/usr/bin/env bash
# Scaffold a new system test (Cascade-style).
set -euo pipefail

usage() {
  cat <<EOF >&2
Usage: $0 <test-name> <description> [<issue-or-pr>]

Creates integration-tests/tests/<test-name>/ from the template and appends a
stub job to integration-tests/system-tests.yml.
EOF
}

if [[ "${1:-}" =~ ^(-h|--help|)$ ]]; then
  usage
  exit 0
fi

job="${1:?test-name}"
description="${2:?description}"
ref="${3:-}"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
workflow="$ROOT/integration-tests/system-tests.yml"
tests_dir="$ROOT/integration-tests/tests"
template="$tests_dir/test-template"

if [[ -e "$tests_dir/$job" ]]; then
  echo "Test '$job' already exists" >&2
  exit 1
fi

cp -a "$template" "$tests_dir/$job"
sed -i "s%<NAME>%${description}%; s%<DESCRIPTION>%${description}%g" "$tests_dir/$job/action.yml"

{
  echo
  if [[ -n "$ref" ]]; then
    echo "  # Added for $ref"
  fi
  cat <<EOF
  ${job}:
    name: ${description}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./.github/actions/set-build-profile
        with:
          build-profile: \${{ inputs.build-profile }}
      - uses: ./tests/${job}
        with:
          log-level: \${{ inputs.log-level }}
EOF
} >> "$workflow"

echo "Created tests/$job and appended job to system-tests.yml"
