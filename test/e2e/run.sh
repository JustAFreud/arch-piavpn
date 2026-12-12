#!/usr/bin/env bash
# End-to-end: the gateway against the fake PIA (test/fakepia), over a real
# WireGuard tunnel. It connects, carries traffic, fails over to the next
# region, recovers from a deleted interface, a killed core and a failing PIA
# API, and stops trying for a while when the credentials are wrong. Port
# forwarding: a port is forwarded through the tunnel, kept across a restart,
# and replaced when PIA refuses it, expires or collides with a port in use.
# DNS: every query, whatever its server, is answered through the tunnel
# (DoH, plain, or PIA's resolvers), and gets SERVFAIL while it is down. The
# control API answers qBittorrent's image as it expects, and its VPN
# restart and the CLI's commands move to another server.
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
# -v: the image declares VOLUME /state, which would otherwise outlive the container.
cleanup() { docker rm -f -v "$LISTENER" >/dev/null 2>&1 || true; stack_cleanup; rm -rf "$PROBE_DIR"; }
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

# in_vpn ARGS...: run the probe from qBittorrent's place in the gateway's
# namespace, with its privileges: "in_vpn get URL", "in_vpn put URL BODY",
# "in_vpn resolve NAME", "in_vpn dns SERVER udp|tcp" (see test/leak/probe).
in_vpn() {
  docker run --rm --network "container:$(vpn)" --cap-drop NET_RAW --security-opt no-new-privileges:true \
    -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" "$@" 2>/dev/null | tr -d '\n' || true
}

# The name only the fake's resolvers answer, and its answer
# (fakepia.DNSTestName): a query that gets it went through the tunnel.
DNS_NAME=dns-test.fakepia.test
DNS_ANSWER=192.0.2.53

# dns_via_tunnel PROTO: the fake saw a PROTO (doh, udp) query for DNS_NAME
# from the tunnel's address, so it came through the tunnel.
dns_via_tunnel() {
  local logs
  logs="$(fakepia_logs)"
  grep -q "dns: $1 query for $DNS_NAME from $(vpn_status "tunnel ip"):" <<<"$logs"
}

fakepia_id() { compose ps -q fakepia; }
pf() { docker exec "$(fakepia_id)" fakepia pf "$@" >/dev/null; } # change the fake's port forwarding
fakepia_logs() { compose logs fakepia 2>&1; }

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
  docker rm -f -v "$LISTENER" >/dev/null 2>&1 || true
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
# The README's check, word for word: a one-off container of the vpn service.
if compose run --rm --no-deps vpn piavpn check 2>&1 | grep -q "^Configuration:"; then
  pass "docker compose run --rm vpn piavpn check runs the check"
else
  fail "docker compose run --rm vpn piavpn check does not run the check"
fi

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

echo "==> DNS"
start
expect "a name resolves through resolv.conf, as qBittorrent resolves names" "$(in_vpn resolve "$DNS_NAME")" "$DNS_ANSWER"
if dns_via_tunnel doh; then pass "over DoH, through the tunnel"; else fail "the fake saw no DoH query from the tunnel"; fi
expect "a query to 8.8.8.8 over UDP is answered by piavpn" "$(in_vpn dns 8.8.8.8 udp)" "$DNS_ANSWER"
expect "and over TCP" "$(in_vpn dns 8.8.8.8 tcp)" "$DNS_ANSWER"
docker exec "$(vpn)" piavpn stop >/dev/null
if wait_status STOPPED 30; then
  expect "while the tunnel is down: SERVFAIL, at once" "$(in_vpn dns 8.8.8.8 udp)" SERVFAIL
fi
docker exec "$(vpn)" piavpn start >/dev/null
if wait_port "" 120 >/dev/null; then
  expect "health checks DNS too" "$(healthy)" healthy
fi
stack_cleanup

echo "==> DNS: plain DNS through the tunnel"
start DNS_MODE=plain DNS_UPSTREAMS=198.51.100.10
expect "a name resolves" "$(in_vpn resolve "$DNS_NAME")" "$DNS_ANSWER"
if dns_via_tunnel udp; then pass "over UDP, through the tunnel"; else fail "the fake saw no plain query from the tunnel"; fi
stack_cleanup

echo "==> DNS: PIA's resolvers"
start DNS_MODE=pia
expect "a name resolves through the resolver addKey named" "$(in_vpn resolve "$DNS_NAME")" "$DNS_ANSWER"
if dns_via_tunnel udp; then pass "over UDP, through the tunnel"; else fail "the fake saw no plain query from the tunnel"; fi
stack_cleanup

echo "==> port forwarding"
start
if forwarded="$(wait_port "")"; then
  expect "the first port PIA grants" "$forwarded" 40001
  expect "health with a forwarded port" "$(healthy)" healthy
  tunnel_ip="$(vpn_status "tunnel ip")"
  listen "$forwarded" 40999 "$WEBUI_PORT"
  expect "a connection through the tunnel reaches the forwarded port" "$(from_fakepia "http://$tunnel_ip:$forwarded/")" "qbittorrent stand-in"
  expect "other ports stay closed on the tunnel" "$(from_fakepia "http://$tunnel_ip:40999/")" ""
  expect "the WebUI is closed on the tunnel" "$(from_fakepia "http://$tunnel_ip:$WEBUI_PORT/")" ""
  logs="$(fakepia_logs)"
  if grep -q "bindPort from 10\.13\.[0-9.]*:[0-9]*: port $forwarded bound" <<<"$logs" && ! grep -q "not from inside the tunnel" <<<"$logs"; then
    pass "getSignature and bindPort travel inside the tunnel"
  else
    fail "port forwarding calls did not all come through the tunnel"
  fi
fi

echo "==> port forwarding: a restart keeps the port"
# The fake's server list names two of a region's four servers per fetch (1
# and 2, then 3 and 4), as PIA's names a rotating subset: the list fetched
# after the restart does not name the server holding the port.
server="$(vpn_status server)"
docker rm -f -v "$LISTENER" >/dev/null 2>&1 || true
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

echo "==> control API and CLI"
start
API=http://127.0.0.1:8000/v1
if first="$(wait_port "")"; then
  server="$(vpn_status server)"
  expect "the forwarded port, as qBittorrent's image reads it" "$(in_vpn get "$API/portforward")" "{\"port\":$first}"
  expect "the same on the older route" "$(in_vpn get "$API/openvpn/portforwarded")" "{\"port\":$first}"
  expect "the VPN status" "$(in_vpn get "$API/vpn/status")" '{"status":"running"}'
  expect "the public IP route names the region" "$(in_vpn get "$API/publicip/ip")" '{"city":"","country":"","public_ip":"","region":"uk"}'
  vpn_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(vpn)")"
  expect "the control API is closed to the LAN" "$(curl -s -m 3 "http://$vpn_ip:8000/v1/portforward" || true)" ""
  expect "and to the tunnel" "$(from_fakepia "http://$(vpn_status "tunnel ip"):8000/v1/portforward")" ""
  expect "a bad request changes nothing" "$(in_vpn put "$API/vpn/status" '{"status":"paused"}')$(vpn_status state)" \
    '{"error":"status must be \"running\" or \"stopped\""}CONNECTED'

  # qBittorrent's image restarts the VPN this way when no usable port comes.
  in_vpn put "$API/vpn/status" $'{\n  "status": "stopped"\n}' >/dev/null
  if wait_status STOPPED 30; then pass "PUT stopped takes the tunnel down"; else fail "PUT stopped: not STOPPED"; fi
  expect "the status reads stopped" "$(in_vpn get "$API/vpn/status")" '{"status":"stopped"}'
  expect "no port while stopped" "$(in_vpn get "$API/portforward")" '{"port":0}'
  if docker exec "$(vpn)" piavpn health >/dev/null 2>&1; then fail "healthy while stopped"; else pass "unhealthy while stopped"; fi
  in_vpn put "$API/vpn/status" '{"status": "running"}' >/dev/null
  if second="$(wait_port "$first" 90)"; then
    pass "PUT running connects again, with a new port ($first -> $second)"
    if [[ "$(vpn_status server)" != "$server" ]]; then pass "on another server"; else fail "on the same server ($server)"; fi
    expect "qBittorrent's image reads the new port" "$(in_vpn get "$API/portforward")" "{\"port\":$second}"
  fi
  if grep -q "control API: stop requested" <<<"$(compose logs vpn 2>&1)"; then pass "who asked is logged"; else fail "the API's request is not logged"; fi

  # The CLI, in the vpn container.
  server="$(vpn_status server)"
  tunnel_ip="$(vpn_status "tunnel ip")"
  out="$(docker exec "$(vpn)" piavpn reconnect 2>&1)"
  if [[ "$out" == *"reconnecting to another server"* ]]; then pass "piavpn reconnect"; else fail "piavpn reconnect said '$out'"; fi
  if wait_new_tunnel "$tunnel_ip" 120; then
    if [[ "$(vpn_status server)" != "$server" ]]; then pass "reconnected to another server"; else fail "reconnected to the same server ($server)"; fi
  else
    fail "piavpn reconnect did not reconnect"
  fi
  # The API's start was less than a minute earlier, so this one waited.
  if grep -q "waiting before the requested connection" <<<"$(compose logs vpn 2>&1)"; then
    pass "requested connections are a minute apart"
  else
    fail "the second requested connection did not wait"
  fi

  out="$(docker exec "$(vpn)" piavpn stop 2>&1)"
  if [[ "$out" == stopping* ]] && wait_status STOPPED 30; then pass "piavpn stop"; else fail "piavpn stop: '$out', state $(vpn_status state)"; fi
  out="$(docker exec "$(vpn)" piavpn reconnect 2>&1 || true)"
  if [[ "$out" == *"use 'piavpn start'"* ]]; then pass "piavpn reconnect refuses while stopped"; else fail "piavpn reconnect while stopped: '$out'"; fi
  docker exec "$(vpn)" piavpn start >/dev/null
  if wait_port "" 120 >/dev/null; then
    pass "piavpn start"
    expect "health after start" "$(healthy)" healthy
  fi

  regions="$(docker exec "$(vpn)" piavpn regions 2>&1)"
  if grep -Eq '^uk +Fake uk +yes +in PIA_REGIONS$' <<<"$regions" && grep -Eq '^nl ' <<<"$regions"; then
    pass "piavpn regions"
  else
    fail "piavpn regions printed: $regions"
  fi
fi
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
