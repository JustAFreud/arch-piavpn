#!/usr/bin/env bash
# Upgrade and rollback, end to end, as the README describes them: change the
# image, "docker compose up -d", with the same state volume.
#
# The release runs first. That means the code of the published image (the
# commit its revision label names), built as a test build, because only a
# test build trusts the fake PIA. Then the current code takes over, then the
# release again. The fake PIA stays the same throughout (FAKEPIA_IMAGE).
#   - After the upgrade: the same server and forwarded port, with no new
#     port asked of PIA. The state file carried them over.
#   - After the rollback: connected. The same port if both versions use the
#     same state file version; otherwise a new port, once (README,
#     "Rolling back").
#
# Usage: test/upgrade/run.sh [IMAGE] [RELEASE]
#   IMAGE    the current test build (default arch-piavpn:test-fakepia)
#   RELEASE  the published image to upgrade from (default
#            ghcr.io/justafreud/arch-piavpn:latest)
# Run it from a clone that has the release's commit. Needs docker and sudo.
set -euo pipefail

IMAGE="${1:-arch-piavpn:test-fakepia}"
RELEASE="${2:-ghcr.io/justafreud/arch-piavpn:latest}"
PREVIOUS=arch-piavpn:test-previous
# shellcheck source=../lib/stack.sh
. "$(dirname "$0")/../lib/stack.sh"

failures=0
pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1" >&2; failures=$((failures + 1)); }
expect() { if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1: '$2', want '$3'"; fi; }

src="$(mktemp -d)"
cleanup() {
  stack_cleanup
  git -C "$STACK_ROOT" worktree remove --force "$src/release" >/dev/null 2>&1 || true
  rm -rf "$src"
}
trap cleanup EXIT

# ---- The release's code, as a test build ------------------------------------
docker pull -q "$RELEASE" >/dev/null
revision="$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$RELEASE")"
[[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { echo "$RELEASE has no revision label" >&2; exit 1; }
git -C "$STACK_ROOT" worktree add --detach "$src/release" "$revision" >/dev/null 2>&1
echo "==> building the release's code ($revision) as a test build"
docker build -q --build-arg BUILD_TAGS=fakepia -t "$PREVIOUS" "$src/release" >/dev/null

state_version() { sed -n 's/^const Version = \([0-9]*\)$/\1/p' "$1/internal/state/state.go"; }
same_state_version=0
[[ "$(state_version "$src/release")" == "$(state_version "$STACK_ROOT")" ]] && same_state_version=1

new_ports() { compose logs fakepia 2>&1 | grep -c "getSignature from" || true; }

# switch_to IMAGE: what an upgrade or rollback does.
switch_to() {
  sed -i '/^VPN_IMAGE=/d' "$STACK_WORK/.env"
  echo "VPN_IMAGE=$1" >>"$STACK_WORK/.env"
  compose up -d vpn >/dev/null 2>&1
}

# ---- Release ------------------------------------------------------------------
stack_init "$PREVIOUS" piavpn-upgrade "FAKEPIA_IMAGE=$IMAGE"
stack_up -d vpn >/dev/null 2>&1
echo "==> the release"
if ! wait_status CONNECTED 120 || ! port="$(wait_port "" 120)"; then
  stack_logs
  exit 1
fi
server="$(vpn_status server)"
pass "connected to $server, port $port"
asked="$(new_ports)"

# ---- Upgrade ------------------------------------------------------------------
echo "==> upgrade to the current code"
switch_to "$IMAGE"
if wait_status CONNECTED 120 && upgraded="$(wait_port "" 120)"; then
  expect "running the current code" "$(docker inspect --format '{{.Image}}' "$(compose ps -q vpn)")" \
    "$(docker image inspect --format '{{.Id}}' "$IMAGE")"
  expect "the same server" "$(vpn_status server)" "$server"
  expect "the same port" "$upgraded" "$port"
  expect "no new port was asked of PIA" "$(new_ports)" "$asked"
else
  fail "not connected with a port after the upgrade"
  stack_logs
fi

# ---- Rollback -----------------------------------------------------------------
echo "==> roll back to the release"
switch_to "$PREVIOUS"
if wait_status CONNECTED 120 && back="$(wait_port "" 120)"; then
  if (( same_state_version )); then
    expect "the same port (the same state file version)" "$back" "$port"
  else
    pass "a port ($back); the state file's version changed, so a new one is expected"
  fi
else
  fail "not connected with a port after the rollback"
  stack_logs
fi

if (( failures )); then
  echo "$failures upgrade check(s) failed" >&2
  exit 1
fi
echo "upgrade and rollback passed"
