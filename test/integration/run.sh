#!/usr/bin/env bash
# Runs the integration tests (files tagged "integration") against the real
# kernel and the image's own nft/ip binaries. Each package's tests run as root
# in a fresh privileged container with no network, so they can change the
# firewall and routes freely without touching the host.
#
# Usage: test/integration/run.sh [IMAGE]   (default arch-piavpn:test; build it with 'make image')
set -euo pipefail

IMAGE="${1:-arch-piavpn:test}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
cd "$ROOT"

failed=0
for pkg in $(grep -rl --include='*_test.go' '^//go:build integration' internal cmd | xargs -n1 dirname | sort -u); do
  name="$(echo "$pkg" | tr '/' '_')"
  echo "==> $pkg"
  CGO_ENABLED=0 go test -c -tags integration -o "$OUT/$name.test" "./$pkg"
  # Test binaries read testdata/ relative to their package, as with go test.
  if ! docker run --rm --privileged --network none \
      -v "$OUT:/tests:ro" -v "$ROOT:/src:ro" -w "/src/$pkg" \
      --entrypoint "/tests/$name.test" "$IMAGE" -test.v -test.count=1 \
      | grep -E '^\s*--- (FAIL|SKIP)|^--- PASS|^(PASS|FAIL)$|_test\.go:[0-9]+'; then
    failed=1
  fi
  [[ "${PIPESTATUS[0]}" -eq 0 ]] || failed=1
done
exit "$failed"
