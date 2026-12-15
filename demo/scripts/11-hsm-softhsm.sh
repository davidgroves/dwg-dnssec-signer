#!/usr/bin/env bash
# Compatibility wrapper: SoftHSM PKCS#11 zone is now pkcs11.
exec "$(cd "$(dirname "$0")" && pwd)/11-hsm-pkcs11.sh" "$@"
