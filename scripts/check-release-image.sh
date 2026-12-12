#!/usr/bin/env bash
# Checks that IMAGE is a release build, not a test build: a test build
# ("make test-image") trusts the fake PIA's keys, so publishing one would let
# anyone holding those keys impersonate PIA. Run on every image before it is
# pushed. Needs docker and go.
#
# Usage: scripts/check-release-image.sh IMAGE
set -euo pipefail

IMAGE="$1"
work="$(mktemp -d)"
container=""
# -v: the image declares VOLUME /state, which would otherwise outlive the container.
cleanup() {
  [[ -n "$container" ]] && docker rm -f -v "$container" >/dev/null 2>&1
  rm -rf "$work"
}
trap cleanup EXIT

failed=0
fail() { echo "FAIL  $1" >&2; failed=1; }

container="$(docker create "$IMAGE")"
docker cp "$container:/usr/local/bin/piavpn" "$work/piavpn"

# The build tags are recorded in the binary.
if go version -m "$work/piavpn" | grep -E '^\s+build\s+-tags=' | grep -q fakepia; then
  fail "piavpn was built with the fakepia tag"
fi
if docker run --rm "$IMAGE" version | grep -q fakepia; then
  fail "piavpn reports a test version"
fi
if docker cp "$container:/usr/local/bin/fakepia" "$work/fakepia" >/dev/null 2>&1; then
  fail "the image contains the fake PIA server"
fi

if (( failed )); then
  echo "$IMAGE is a test build; never publish it" >&2
  exit 1
fi
echo "ok    $IMAGE is a release build"
