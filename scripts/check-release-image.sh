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

# Each answer is read before it is searched, so a command that fails is a
# failure too, not "no match". The build tags are recorded in the binary.
build="$(go version -m "$work/piavpn")" || fail "cannot read piavpn's build tags"
if grep -qE '^\s+build\s+-tags=.*fakepia' <<<"$build"; then
  fail "piavpn was built with the fakepia tag"
fi
version="$(docker run --rm "$IMAGE" version)" || fail "cannot run piavpn"
if [[ "$version" == *fakepia* ]]; then
  fail "piavpn reports a test version"
fi
if docker cp "$container:/usr/local/bin/fakepia" "$work/fakepia" >/dev/null 2>&1; then
  fail "the image contains the fake PIA server"
fi

if (( failed )); then
  echo "$IMAGE is not known to be a release build; never publish it" >&2
  exit 1
fi
echo "ok    $IMAGE is a release build"
