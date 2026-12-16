#!/usr/bin/env bash
# Sketch: Model 2 peers with disjoint UNIVERSAL algorithms (13 vs 8).
#
# Requires signing.multi_alg_policy = "multi-alg-rules" on both signers.
# Under the default (RFC 4035 "all"), peer-dnskey-add of a different algorithm
# is rejected.
#
# This is a documentation/ops sketch — the compose lab still defaults to a
# shared algorithm. Wire it into dual-signer0/1 configs when exercising
# disjoint algs manually:
#
#   [zones.signing]
#   multi_alg_policy = "multi-alg-rules"
#
# Then import the other provider's public ZSK (alg 8 on the alg-13 signer):
#
#   dwg-dnssec-signer-inline ctl peer-dnskey-add \
#     --zone dual.example. --presentation "256 3 8 <base64…>"
#
# Offline equivalent:
#
#   dwg-dnssec-signer sign ... --extra-dnskey peer-zsk.key \
#     --multi-alg-policy multi-alg-rules
#
# See docs/src/guides/multi-signer.md and STANDARDS.md § Multi-signer DNSSEC.

set -euo pipefail
echo "32-dual-disjoint-alg-sketch: see script comments (no automated compose run)."
exit 0
