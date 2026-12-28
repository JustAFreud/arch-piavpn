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
# restart and the CLI's commands move to another server. piavpn's own ports
# (DNS, control API) cannot be taken from it, not even while the core
# restarts, and a program that took them before piavpn started receives
# nothing.
#
# Usage: test/e2e/run.sh [IMAGE]   (default arch-piavpn:test-fakepia, a test
# build from "make test-image"; needs docker, sudo and go)
set -euo pipefail

IMAGE="${1:-arch-piavpn:test-fakepia}"
# shellcheck source=../lib/stack.sh
. "$(dirname "$0")/../lib/stack.sh"
trap stack_exit EXIT
probe_build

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
through_tunnel() { in_vpn get http://10.13.128.1/; }

healthy() { docker exec "$(vpn)" piavpn health 2>&1 && echo healthy; }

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

pf() { fakepia pf "$@"; } # change the fake's port forwarding
fakepia_logs() { compose logs fakepia 2>&1; }

# wait_port_error TEXT: wait until "piavpn status" shows a port error with TEXT.
wait_port_error() { wait_for 60 status_has "port error" "$1"; }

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
tunnel_ip="$(vpn_status "tunnel ip")"
expect "traffic goes through the tunnel" "$(through_tunnel)" "$tunnel_ip"
expect "health" "$(healthy)" healthy
# The README's check, word for word: a one-off container of the vpn service.
# Its output is read whole first, as in log_has.
if grep -q "^Configuration:" <<<"$(compose run --rm --no-deps vpn piavpn check 2>&1)"; then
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
tokens_before="$(fakepia tokens)"
# All the while, a program in the namespace tries to take piavpn's own ports:
# the parent holds them while the core restarts (cmd/piavpn/ports.go).
squatter 30
sleep 1 # trying by then
docker exec "$(vpn)" pkill -KILL -f "piavpn core"
if wait_new_tunnel "$tunnel_ip"; then
  pass "the parent restarted the core, which reconnected"
  tunnel_ip="$(vpn_status "tunnel ip")"
  expect "traffic goes through the new tunnel" "$(through_tunnel)" "$tunnel_ip"
  expect "health" "$(healthy)" healthy
  # The token is kept under /run, which outlives the core.
  expect "the restarted core reuses the token (no new login)" \
    "$(fakepia tokens)" "$tokens_before"
  expect "DNS answers on the same socket" "$(in_vpn resolve "$DNS_NAME")" "$DNS_ANSWER"
else
  fail "not reconnected after the core was killed"
fi
# PIA puts the token inside the lease's payload (docs/security.md, T24), so
# that field is decoded: the check sees the token wherever else it is.
token="$(docker exec "$(vpn)" cat /run/piavpn/token.json | jq -r .token.value)"
state="$(docker exec "$(vpn)" cat /state/state.json)"
expect "the state volume holds the token only in the lease's payload" \
  "$(jq --arg t "$token" '[paths(strings) as $p | {p: ($p | join(".")), v: getpath($p)}
    | select((.v | contains($t)) or (.v | (@base64d? // "") | contains($t))) | .p] | join(" ")' <<<"$state")" '"lease.payload"'
if log_has vpn "restarting the core"; then pass "the restart is logged"; else fail "no 'restarting the core' in the log"; fi
expect "a program trying all the while took none of piavpn's ports" "$(squatter_result)" "took 0, received 0"
stack_cleanup

echo "==> piavpn's own ports taken first"
# A program took piavpn's ports a second before piavpn started
# (test/e2e/compose.squatter-first.yaml), and holds them for 40 s. piavpn
# keeps the network closed and waits for them; meanwhile, what is sent to
# them never reaches the program: the firewall gives it only to piavpn's own
# sockets.
STACK_OVERRIDES=(test/e2e/compose.squatter-first.yaml)
stack_init "$IMAGE" piavpn-e2e "PROBE_DIR=$PROBE_DIR"
stack_up -d vpn || { stack_logs; exit 1; }
if wait_for 30 log_has vpn "cannot hold piavpn's own ports"; then
  pass "piavpn waits for its ports"
  if log_has vpn "squat: took udp4 127.0.0.1:53" && log_has vpn "squat: took tcp4 127.0.0.1:8000"; then
    pass "the program holds them"
  else
    fail "the program did not get the ports first, so nothing was tested"
  fi
  if docker exec "$(vpn)" piavpn health >/dev/null 2>&1; then fail "healthy while it cannot serve"; else pass "unhealthy meanwhile"; fi
  expect "a DNS query to 127.0.0.1 gets no answer (UDP)" "$(in_vpn dns 127.0.0.1 udp)" ""
  expect "nor over TCP" "$(in_vpn dns 127.0.0.1 tcp)" ""
  expect "a control API request gets no answer" "$(in_vpn get http://127.0.0.1:8000/v1/vpn/status)" ""
  if log_has vpn "squat: done:"; then fail "the program stopped before the checks ended, so they prove less"; fi
else
  fail "piavpn never said its ports were taken"
  stack_logs
fi
if wait_for 60 log_has vpn "squat: done:"; then
  expect "the program received nothing" "$(compose logs vpn 2>&1 | sed -n 's/.*squat: done: took [0-9]*, //p')" "received 0"
else
  fail "the program never reported what it received"
fi
if wait_for 120 docker exec "$(vpn)" piavpn health >/dev/null 2>&1; then
  pass "piavpn took its ports once they were free, connected, and is healthy"
  expect "DNS answers" "$(in_vpn resolve "$DNS_NAME")" "$DNS_ANSWER"
else
  fail "piavpn did not recover once its ports were free"
  stack_logs
fi
stack_cleanup
STACK_OVERRIDES=()

echo "==> the networks the WebUI answers"
# By default, private and home VPN ranges only. The Docker host's own address
# on this test's network is not in them (it stands for the internet here); a
# private address, given to the host's loopback for this, is.
start WEBUI_ALLOWED_CIDRS=
standin "$WEBUI_PORT"
webui_from() { # webui_from ADDRESS: the WebUI's answer to a client there (000: none)
  curl -s -o /dev/null -m 3 -w '%{http_code}' --interface "$1" "http://203.0.113.2:$WEBUI_PORT/" || true
}
sudo ip addr add 10.254.254.2/32 dev lo
expect "a client with a private address is answered" "$(webui_from 10.254.254.2)" 200
expect "one with an internet address is not" "$(webui_from 203.0.113.1)" 000
sudo ip addr del 10.254.254.2/32 dev lo
stack_cleanup

echo "==> DNS"
start
expect "a name resolves through resolv.conf, as qBittorrent resolves names" "$(in_vpn resolve "$DNS_NAME")" "$DNS_ANSWER"
if dns_via_tunnel doh; then pass "over DoH, through the tunnel"; else fail "the fake saw no DoH query from the tunnel"; fi
expect "a query to a public resolver over UDP is answered by piavpn" "$(in_vpn dns 192.0.2.2 udp)" "$DNS_ANSWER"
expect "and over TCP" "$(in_vpn dns 192.0.2.2 tcp)" "$DNS_ANSWER"
docker exec "$(vpn)" piavpn stop >/dev/null
if wait_status STOPPED 30; then
  expect "while the tunnel is down: SERVFAIL, at once" "$(in_vpn dns 192.0.2.2 udp)" SERVFAIL
else
  fail "not STOPPED, so DNS with the tunnel down was not tested"
fi
docker exec "$(vpn)" piavpn start >/dev/null
if wait_port "" 120 >/dev/null; then
  expect "health checks DNS too" "$(healthy)" healthy
else
  fail "no port after piavpn start"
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
  standin "$forwarded" 40999 "$WEBUI_PORT"
  expect "a connection through the tunnel reaches the forwarded port" "$(from_fakepia get "http://$tunnel_ip:$forwarded/")" "qbittorrent stand-in"
  expect "other ports stay closed on the tunnel" "$(from_fakepia get "http://$tunnel_ip:40999/")" ""
  expect "the WebUI is closed on the tunnel" "$(from_fakepia get "http://$tunnel_ip:$WEBUI_PORT/")" ""
  logs="$(fakepia_logs)"
  if grep -q "bindPort from 10\.13\.[0-9.]*:[0-9]*: port $forwarded bound" <<<"$logs" && ! grep -q "not from inside the tunnel" <<<"$logs"; then
    pass "getSignature and bindPort travel inside the tunnel"
  else
    fail "port forwarding calls did not all come through the tunnel"
  fi
else
  fail "no forwarded port"
fi

echo "==> port forwarding: a restart keeps the port"
# The fake's server list names two of a region's four servers per fetch (1
# and 2, then 3 and 4), as PIA's names a rotating subset: the list fetched
# after the restart does not name the server holding the port.
server="$(vpn_status server)"
standin_stop
compose restart vpn >/dev/null 2>&1
sleep 2
if after="$(wait_port "" 90)"; then
  expect "the same server after a restart" "$(vpn_status server)" "$server"
  expect "the same port after a restart" "$after" "$forwarded"
  expect "no new port was requested" "$(grep -c "getSignature from" <<<"$(fakepia_logs)")" 1
else
  fail "no port after a restart"
fi

echo "==> port forwarding: PIA refuses the lease"
new_lease
if refused="$(wait_port "$forwarded")"; then
  pass "a new port after the refusal ($forwarded -> $refused)"
  expect "health" "$(healthy)" healthy
else
  fail "no new port after the refusal"
fi

echo "==> port forwarding: bindPort busy (409)"
pf bind-status 409
if wait_port_error "HTTP 409"; then pass "the status shows the error"; else fail "no 'HTTP 409' in the status"; fi
pf bind-status 0
if busy="$(wait_port "$refused")"; then pass "a new port after 409 ($refused -> $busy)"; else fail "no new port after 409"; fi

echo "==> port forwarding: getSignature rejects the token (401)"
# tunnel_logins / outside_logins: logins the fake saw through the tunnel or
# outside it.
tunnel_logins() { grep -c "token request from .*, through the tunnel" <<<"$(fakepia_logs)" || true; }
outside_logins() { grep -c "token request from .*, outside the tunnel" <<<"$(fakepia_logs)" || true; }
outside_before="$(outside_logins)" tunnel_before="$(tunnel_logins)"
pf signature-status 401
new_lease
if wait_port_error "HTTP 401"; then pass "the status shows the error"; else fail "no 'HTTP 401' in the status"; fi
pf signature-status 0
if rejected="$(wait_port "$busy")"; then pass "a new port once PIA accepts again ($busy -> $rejected)"; else fail "no new port once PIA accepts again"; fi
expect "the tunnel stayed up throughout" "$(vpn_status state)" CONNECTED
# The rejected token was renewed while connected: through the tunnel, never
# through the bootstrap exception outside it.
if (( $(tunnel_logins) > tunnel_before )); then
  pass "the new token was requested through the tunnel"
else
  fail "no login through the tunnel after the 401 ($(tunnel_logins) before and after)"
fi
expect "no login outside the tunnel while connected" "$(outside_logins)" "$outside_before"
expect "the bootstrap exception stayed closed" \
  "$(docker exec "$(vpn)" nft -j list set inet piavpn boot_dst | jq '[.nftables[].set.elem // empty | .[]] | length')" 0

echo "==> port forwarding: a lease near its expiry is replaced"
pf lifetime 40s
new_lease
if short="$(wait_port "$rejected")"; then
  pf lifetime 1440h
  if renewed="$(wait_port "$short" 60)"; then pass "renewed before it expired ($short -> $renewed)"; else fail "a 40 s lease was not renewed"; fi
else
  fail "no 40 s lease, so its renewal was not tested"
fi

echo "==> port forwarding: a port in use inside the gateway is never forwarded"
before="$(port)"
pf next-port "$WEBUI_PORT"
new_lease
if collided="$(wait_port "$before")"; then
  if [[ "$collided" != "$WEBUI_PORT" ]]; then pass "WEBUI_PORT ($WEBUI_PORT) was refused; got $collided"; else fail "WEBUI_PORT was forwarded"; fi
else
  fail "no other port after a colliding one"
fi
if log_has vpn "PIA gave an unusable port: port $WEBUI_PORT is used inside the gateway"; then
  pass "the collision is logged"
else
  fail "no collision in the log"
fi
if log_has fakepia "port $WEBUI_PORT bound"; then fail "WEBUI_PORT was bound"; else pass "WEBUI_PORT was never bound"; fi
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
  expect "the control API is closed to the LAN" "$(curl -s -m 3 "http://$(vpn_ip):8000/v1/portforward" || true)" ""
  expect "and to the tunnel" "$(from_fakepia get "http://$(vpn_status "tunnel ip"):8000/v1/portforward")" ""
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
  else
    fail "PUT running: no new port"
  fi
  if log_has vpn "control API: stop requested"; then pass "who asked is logged"; else fail "the API's request is not logged"; fi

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
  if log_has vpn "waiting before the requested connection"; then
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
  else
    fail "piavpn start: no port"
  fi

  regions="$(docker exec "$(vpn)" piavpn regions 2>&1)"
  if grep -Eq '^uk +Fake uk +yes +in PIA_REGIONS$' <<<"$regions" && grep -Eq '^nl ' <<<"$regions"; then
    pass "piavpn regions"
  else
    fail "piavpn regions printed: $regions"
  fi
else
  fail "no forwarded port, so the control API and the CLI were not tested"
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
if wait_for 90 status_has "last error" "HTTP 502"; then
  pass "the failure is reported"
  fakepia token-status 0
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
else
  fail "wrong credentials did not lead to AUTH_FAILED"
fi

finish end-to-end
