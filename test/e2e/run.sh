#!/usr/bin/env bash
# End-to-end: the gateway against the fake PIA (test/fakepia), over a real
# WireGuard tunnel. It connects, carries traffic, fails over to the next
# region, recovers from a deleted interface, a killed core and a failing PIA
# API, and stops trying for a while when the credentials are wrong. Port
# forwarding: a port is forwarded through the tunnel, kept across a restart,
# and replaced when PIA refuses it, expires or collides with a port in use.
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
cleanup() { docker rm -f "$LISTENER" >/dev/null 2>&1 || true; stack_cleanup; rm -rf "$PROBE_DIR"; }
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

fakepia_id() { compose ps -q fakepia; }
pf() { docker exec "$(fakepia_id)" fakepia pf "$@" >/dev/null; } # change the fake's port forwarding
fakepia_logs() { compose logs fakepia 2>&1; }

# port: the forwarded port in "piavpn status", or nothing.
port() { vpn_status port | sed -n 's/^\([0-9][0-9]*\) .*/\1/p'; }

# wait_port OLD [TIMEOUT]: wait for a forwarded port other than OLD ("" for
# any), and print it.
wait_port() {
  local deadline=$((SECONDS + ${2:-60})) p
  while :; do
    p="$(port)"
    if [[ -n "$p" && "$p" != "$1" ]]; then echo "$p"; return 0; fi
    if (( SECONDS >= deadline )); then
      echo "no new forwarded port within ${2:-60} s (port '$p', error '$(vpn_status "port error")')" >&2
      return 1
    fi
    sleep 1
  done
}

# wait_port_error TEXT: wait until "piavpn status" shows a port error with TEXT.
wait_port_error() {
  local deadline=$((SECONDS + 60))
  until [[ "$(vpn_status "port error")" == *"$1"* ]]; do
    (( SECONDS >= deadline )) && return 1
    sleep 1
  done
}

# from_fakepia URL: fetch URL from the fake PIA's network namespace, as a
# peer on the internet would reach us through PIA.
from_fakepia() {
  docker run --rm --network "container:$(fakepia_id)" -v "$PROBE_DIR:/probe:ro" \
    --entrypoint /probe/probe "$IMAGE" get "$1" 2>/dev/null | tr -d '\n'
}

# listen PORT...: a stand-in for qBittorrent's listener in the gateway's namespace.
LISTENER=piavpn-e2e-listener
listen() {
  docker rm -f "$LISTENER" >/dev/null 2>&1 || true
  docker run -d --name "$LISTENER" --network "container:$(vpn)" --cap-drop NET_RAW \
    --security-opt no-new-privileges:true -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" serve "$@" >/dev/null
  sleep 1
}

# new_lease: make the fake refuse the current lease once, so piavpn asks for
# a new port.
new_lease() {
  pf refuse "invalid payload or signature"
  wait_port_error "invalid payload" || fail "the refusal never showed in the status"
  pf refuse ""
}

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

echo "==> port forwarding"
start
if forwarded="$(wait_port "")"; then
  expect "the first port PIA grants" "$forwarded" 40001
  expect "health with a forwarded port" "$(healthy)" healthy
  tunnel_ip="$(vpn_status "tunnel ip")"
  listen "$forwarded" 40999
  expect "a connection through the tunnel reaches the forwarded port" "$(from_fakepia "http://$tunnel_ip:$forwarded/")" "qbittorrent stand-in"
  expect "other ports stay closed on the tunnel" "$(from_fakepia "http://$tunnel_ip:40999/")" ""
  logs="$(fakepia_logs)"
  if grep -q "bindPort from 10\.13\.[0-9.]*:[0-9]*: port $forwarded bound" <<<"$logs" && ! grep -q "not from inside the tunnel" <<<"$logs"; then
    pass "getSignature and bindPort travel inside the tunnel"
  else
    fail "port forwarding calls did not all come through the tunnel"
  fi
fi

echo "==> port forwarding: a restart keeps the port"
# The fake's server list names one of a region's two servers per fetch, as
# PIA's names a rotating subset: the list fetched after the restart does not
# name the server holding the port.
server="$(vpn_status server)"
docker rm -f "$LISTENER" >/dev/null 2>&1 || true
compose restart vpn >/dev/null 2>&1
sleep 2
if after="$(wait_port "" 90)"; then
  expect "the same server after a restart" "$(vpn_status server)" "$server"
  expect "the same port after a restart" "$after" "$forwarded"
  expect "no new port was requested" "$(grep -c "getSignature from" <<<"$(fakepia_logs)")" 1
fi

echo "==> port forwarding: PIA refuses the lease"
new_lease
if refused="$(wait_port "$forwarded")"; then
  pass "a new port after the refusal ($forwarded -> $refused)"
  expect "health" "$(healthy)" healthy
fi

echo "==> port forwarding: bindPort busy (409)"
pf bind-status 409
if wait_port_error "HTTP 409"; then pass "the status shows the error"; else fail "no 'HTTP 409' in the status"; fi
pf bind-status 0
if busy="$(wait_port "$refused")"; then pass "a new port after 409 ($refused -> $busy)"; fi

echo "==> port forwarding: getSignature rejects the token (401)"
pf signature-status 401
new_lease
if wait_port_error "HTTP 401"; then pass "the status shows the error"; else fail "no 'HTTP 401' in the status"; fi
pf signature-status 0
if rejected="$(wait_port "$busy")"; then pass "a new port once PIA accepts again ($busy -> $rejected)"; fi
expect "the tunnel stayed up throughout" "$(vpn_status state)" CONNECTED

echo "==> port forwarding: a lease near its expiry is replaced"
pf lifetime 40s
new_lease
if short="$(wait_port "$rejected")"; then
  pf lifetime 1440h
  if renewed="$(wait_port "$short" 60)"; then pass "renewed before it expired ($short -> $renewed)"; else fail "a 40 s lease was not renewed"; fi
fi

echo "==> port forwarding: a port in use inside the gateway is never forwarded"
before="$(port)"
pf next-port "$WEBUI_PORT"
new_lease
if collided="$(wait_port "$before")"; then
  if [[ "$collided" != "$WEBUI_PORT" ]]; then pass "WEBUI_PORT ($WEBUI_PORT) was refused; got $collided"; else fail "WEBUI_PORT was forwarded"; fi
fi
if grep -q "PIA gave an unusable port: port $WEBUI_PORT is used inside the gateway" <<<"$(compose logs vpn 2>&1)"; then
  pass "the collision is logged"
else
  fail "no collision in the log"
fi
if grep -q "port $WEBUI_PORT bound" <<<"$(fakepia_logs)"; then fail "WEBUI_PORT was bound"; else pass "WEBUI_PORT was never bound"; fi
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
