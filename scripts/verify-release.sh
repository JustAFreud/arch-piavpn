#!/usr/bin/env bash
# Checks a published image the way a user should before running it:
#   - it is signed by this repository's release workflow on main (cosign,
#     keyless: the certificate names the workflow, the Rekor transparency
#     log records the signature);
#   - it carries an SBOM and a build provenance attestation, which the
#     signature covers (they are part of the signed image index).
# The release workflow runs it before tagging an image latest.
#
# Needs cosign 3 or later, and docker with buildx.
#
# Usage: scripts/verify-release.sh IMAGE   (e.g. ghcr.io/justafreud/arch-piavpn:latest)
set -euo pipefail

image="${1:?usage: scripts/verify-release.sh IMAGE}"
COSIGN="${COSIGN:-cosign}"

failed=0
fail() { echo "FAIL  $1" >&2; failed=1; }
pass() { echo "ok    $1"; }

if "$COSIGN" verify "$image" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/JustAFreud/arch-piavpn/\.github/workflows/release\.yml@refs/heads/main$' \
  >/dev/null; then
  pass "signed by the release workflow on main"
else
  fail "no valid signature from the release workflow on main"
fi

# BuildKit stores both as attestation manifests in the image index;
# without them, inspect prints {}.
attestation() { # attestation KIND MARKER
  local found
  found="$(docker buildx imagetools inspect "$image" --format "{{json .$1}}" 2>/dev/null || true)"
  if [[ "$found" == *"\"$2\""* ]]; then
    pass "has a $1 attestation ($2)"
  else
    fail "has no $1 attestation"
  fi
}
attestation SBOM SPDX
attestation Provenance SLSA

exit "$failed"
