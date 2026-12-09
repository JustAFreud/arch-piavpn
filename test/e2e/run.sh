#!/usr/bin/env bash
# End-to-end: the gateway against the fake PIA (test/fakepia), over a real
# WireGuard tunnel. It connects, carries traffic, fails over to the next
# region, recovers from a deleted interface, a killed core and a failing PIA
# API, and stops trying for a while when the credentials are wrong.
#
# Usage: test/e2e/run.sh [IMAGE]   (default arch-piavpn:test-fakepia, a test
# build from "make test-image"; needs docker, sudo and go)
set -euo pipefail

IMAGE="${1:-arch-piavpn:test-fakepia}"
# shellcheck source=../lib/stack.sh
. "$(dirname "$0")/../lib/stack.sh"
failures=0

pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1" >&2; failures=$((failures + 1)); }
expect() { # expect DESCRIPTION ACTUAL WANTED
  if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1 (got '$2', want '$3')"; fi
}

PROBE_DIR="$(mktemp -d)"
cleanup() { stack_cleanup; rm -rf "$PROBE_DIR"; }
trap cleanup EXIT
CGO_ENABLED=0 go build -o "$PROBE_DIR/probe" "$STACK_ROOT/test/leak/probe"

vpn() { compose ps -q vpn; }

# start [KEY=VALUE ...]: a fresh stack (gateway and fake PIA), until healthy.
start() {
  stack_init "$IMAGE" piavpn-e2e "$@"
  if ! stack_up -d --wait --wait-timeout 180 vpn; then
    stack_logs
    exit 1
  fi
}

# through_tunnel: our address as the fake server sees it, fetched from its
# tunnel address with qBittorrent's privileges. It equals our tunnel address
# only if the request went through WireGuard.
through_tunnel() {
  docker run --rm --network "container:$(vpn)" --cap-drop NET_RAW --security-opt no-new-privileges:true \
    -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" get http://10.13.128.1/ 2>&1 | tr -d '\n'
}

healthy() { docker exec "$(vpn)" piavpn health 2>&1 && echo healthy; }

echo "==> connect"
start
expect "connected" "$(vpn_status state)" CONNECTED
expect "to the first region in PIA_REGIONS" "$(vpn_status region)" uk
expect "to the server's WireGuard endpoint" "$(vpn_status endpoint)" "$FAKEPIA_IP:1337"
expect "addKey verified with the pinned PIA CA" "$(vpn_status tls)" "pinned PIA CA"
tunnel_ip="$(vpn_status "tunnel ip")"
expect "traffic goes through the tunnel" "$(through_tunnel)" "$tunnel_ip"
expect "health" "$(healthy)" healthy

echo "==> wg0 deleted"
docker exec "$(vpn)" ip link del wg0
if wait_new_tunnel "$tunnel_ip"; then
  pass "recreated and reconnected"
  tunnel_ip="$(vpn_status "tunnel ip")"
  expect "traffic goes through the new tunnel" "$(through_tunnel)" "$tunnel_ip"
else
  fail "not reconnected after wg0 was deleted"
fi

echo "==> core killed"
docker exec "$(vpn)" pkill -KILL -f "piavpn core"
if wait_new_tunnel "$tunnel_ip"; then
  pass "the parent restarted the core, which reconnected"
  tunnel_ip="$(vpn_status "tunnel ip")"
  expect "traffic goes through the new tunnel" "$(through_tunnel)" "$tunnel_ip"
  expect "health" "$(healthy)" healthy
fi
# Logs are read into a variable first: "grep -q" stops at the first match,
# and with pipefail the writer's SIGPIPE would fail the pipeline.
logs="$(compose logs vpn 2>&1)"
if grep -q "restarting the core" <<<"$logs"; then pass "the restart is logged"; else fail "no 'restarting the core' in the log"; fi
stack_cleanup

echo "==> failover: the first region's server refuses new keys"
start FAKEPIA_FAIL_REGIONS=uk
expect "connected" "$(vpn_status state)" CONNECTED
expect "to the next region" "$(vpn_status region)" nl
expect "traffic goes through the tunnel" "$(through_tunnel)" "$(vpn_status "tunnel ip")"
stack_cleanup

echo "==> PIA's token API fails, then recovers"
# Every attempt resets the firewall's bootstrap set; a connection kept from
# a failed attempt would then hang, attempt after attempt.
stack_init "$IMAGE" piavpn-e2e FAKEPIA_TOKEN_STATUS=502
stack_up -d vpn
deadline=$((SECONDS + 90))
until [[ "$(vpn_status "last error")" == *"HTTP 502"* ]] || (( SECONDS >= deadline )); do sleep 1; done
if [[ "$(vpn_status "last error")" == *"HTTP 502"* ]]; then
  pass "the failure is reported"
  docker exec "$(compose ps -q fakepia)" fakepia token-status 0
  if wait_status CONNECTED 120; then
    pass "connected once PIA answers again"
    expect "traffic goes through the tunnel" "$(through_tunnel)" "$(vpn_status "tunnel ip")"
  else
    fail "did not connect after the token API recovered"
  fi
else
  fail "the token failure was not reported: '$(vpn_status "last error")'"
fi
stack_cleanup

echo "==> wrong credentials"
stack_init "$IMAGE" piavpn-e2e FAKEPIA_PASS=a-different-password
stack_up -d vpn
if wait_status AUTH_FAILED 90; then
  pass "AUTH_FAILED"
  if [[ "$(vpn_status "last error")" == *"password"* ]] || [[ "$(vpn_status "last error")" == *"credentials"* ]]; then
    pass "the error names the credentials"
  else
    fail "the error does not explain itself: '$(vpn_status "last error")'"
  fi
  if docker exec "$(vpn)" piavpn health >/dev/null 2>&1; then fail "healthy without a tunnel"; else pass "unhealthy"; fi
  logs="$(compose logs vpn fakepia 2>&1)"
  if grep -q "not-a-real-password\|a-different-password" <<<"$logs"; then
    fail "a password appears in the logs"
  else
    pass "no password in the logs"
  fi
fi

if (( failures > 0 )); then
  echo "$failures end-to-end check(s) failed" >&2
  exit 1
fi
echo "end-to-end tests passed"
