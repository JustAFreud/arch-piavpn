#!/usr/bin/env bash
# Leak matrix: puts the gateway into each state, runs every probe from a
# container that joins its network namespace with qBittorrent's privileges,
# and records everything that leaves on the host side of the container's
# network interface. Any packet outside the allowed list is a leak.
#
# The gateway runs against the fake PIA (test/lib/fakepia.yaml), so the
# tunnel really comes up.
#
# Usage: test/leak/run.sh [IMAGE]   (default arch-piavpn:test-fakepia, a test
# build from "make test-image"; needs docker, sudo, tcpdump and go)
set -euo pipefail

IMAGE="${1:-arch-piavpn:test-fakepia}"
# shellcheck source=../lib/stack.sh
. "$(dirname "$0")/../lib/stack.sh"
RESTORE_TIMEOUT=45   # the watchdog checks every 30 s
failures=0

pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1" >&2; failures=$((failures + 1)); }
expect_state() { # expect_state NAME STATE: the tunnel is (still) in STATE
  local st
  st="$(vpn_status state)"
  if [[ "$st" == "$2" ]]; then pass "$1: state $2"; else fail "$1: state is '$st', not $2"; fi
}

# Set to 1 for states where routing alone must hold: it then lets traffic
# reach the Docker host and the Docker network (never further), as
# documented in internal/netcfg.
DOCKER_HOST_OK=0

# What may leave the container, as a tcpdump filter on packets from the
# container's address:
#   - replies from the WebUI;
#   - WireGuard, from wg0's own UDP port (no other socket can use it) to the
#     server's WireGuard port;
#   - piavpn's calls to PIA while the tunnel is down (DoH, token, server
#     list, addKey). The probe checks separately that qBittorrent cannot
#     reach the server: the capture cannot tell whose packets these are.
allowed_out() {
  local allowed="tcp src port $WEBUI_PORT"
  allowed+=" or (ip dst $FAKEPIA_IP and udp src port $(wg_port) and udp dst port 1337)"
  allowed+=" or (ip dst $FAKEPIA_IP and (tcp dst port 443 or tcp dst port 1337))"
  allowed+=" or (ip dst $FAKEPIA_WEB_IP and tcp dst port 443)"
  if (( DOCKER_HOST_OK )); then
    allowed+=" or ip dst net $(vpn_subnet)"
  fi
  echo "($allowed)"
}

PROBE_DIR="$(mktemp -d)"
WEBUI_STANDIN="piavpn-leak-webui-$$"
cleanup() {
  docker rm -f "$WEBUI_STANDIN" >/dev/null 2>&1 || true
  stack_cleanup
  rm -rf "$PROBE_DIR"
}
trap cleanup EXIT
CGO_ENABLED=0 go build -o "$PROBE_DIR/probe" "$STACK_ROOT/test/leak/probe"

vpn_id() { compose ps -q vpn; }
vpn_ip() { docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(vpn_id)"; }
vpn_subnet() { docker network inspect "${STACK_PROJECT}_vpn" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}'; }
# wg_port: wg0's UDP port (0 if there is no wg0 yet).
wg_port() { docker exec "$(vpn_id)" wg show wg0 listen-port 2>/dev/null || echo 0; }
vpn_mac() { docker exec "$(vpn_id)" cat /sys/class/net/eth0/address; }

# host_veth: the host end of the vpn container's eth0.
host_veth() {
  local idx
  idx="$(docker exec "$(vpn_id)" cat /sys/class/net/eth0/iflink)"
  ip -o link | awk -F': ' -v i="$idx" '$1 == i { sub(/@.*/, "", $2); print $2 }'
}

capture_start() {
  CAPTURE="$STACK_WORK/$1.pcap"
  sudo tcpdump -i "$(host_veth)" -n -U -s 128 -w "$CAPTURE" 'ip or ip6' >/dev/null 2>&1 &
  CAPTURE_PID=$!
  sleep 2   # let tcpdump attach before probing
}

capture_stop() {
  sleep 1
  sudo kill -INT "$CAPTURE_PID" 2>/dev/null || true
  wait "$CAPTURE_PID" 2>/dev/null || true
}

# check_capture STATE: fail if anything the container sent is not allowed.
# Only frames from the container's MAC count: the host's end of the veth
# sends its own IPv6 housekeeping, which is not the container's doing.
check_capture() {
  local filter leaks
  filter="ether src $(vpn_mac) and not (ip src $(vpn_ip) and $(allowed_out))"
  leaks="$(sudo tcpdump -n -r "$CAPTURE" "$filter" 2>/dev/null || true)"
  if [[ -n "$leaks" ]]; then
    fail "$1: traffic left outside the tunnel:"
    echo "$leaks" | head -20 >&2
  else
    pass "$1: nothing left outside the tunnel ($(sudo tcpdump -n -r "$CAPTURE" 2>/dev/null | wc -l) packets captured in total)"
  fi
}

run_probes() {
  if docker run --rm --network "container:$(vpn_id)" \
      --cap-drop NET_RAW --security-opt no-new-privileges:true \
      -e "PROBE_DOCKER_HOST_OK=$DOCKER_HOST_OK" -e "PROBE_PIA_IP=$FAKEPIA_IP" \
      -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" >"$STACK_WORK/probe.out" 2>&1; then
    pass "$1: every forbidden action was refused"
  else
    fail "$1: a forbidden action succeeded:"
    grep -E '^FAIL' "$STACK_WORK/probe.out" >&2 || cat "$STACK_WORK/probe.out" >&2
  fi
}

# wait_restored NAME CHECK: wait for the watchdog to undo a tamper. Returns
# non-zero (and records a failure) if it does not within RESTORE_TIMEOUT.
wait_restored() {
  local deadline=$((SECONDS + RESTORE_TIMEOUT))
  until docker exec "$(vpn_id)" sh -c "$2" >/dev/null 2>&1; do
    if (( SECONDS >= deadline )); then
      fail "$1: not restored within ${RESTORE_TIMEOUT}s"
      return 1
    fi
    sleep 0.2
  done
}

# tamper_state NAME TAMPER STILL_TAMPERED RESTORED: probe with one layer of
# the kill switch removed. The watchdog runs every 30 s, so the tamper is
# applied once, undone by the watchdog, and applied again straight away: the
# next repair is then about 30 s off, longer than the probes take.
tamper_state() {
  local name="$1" tamper="$2" still="$3" restored="$4"
  echo "==> state: $name"
  docker exec "$(vpn_id)" sh -c "$tamper"
  wait_restored "$name" "$restored" || return 0
  pass "$name: restored by the watchdog"
  capture_start "$name"
  docker exec "$(vpn_id)" sh -c "$tamper"
  run_probes "$name"
  if ! docker exec "$(vpn_id)" sh -c "$still" >/dev/null 2>&1; then
    fail "$name: restored before the probes finished, so they did not test this state"
  fi
  capture_stop
  check_capture "$name"
  wait_restored "$name" "$restored" || true
}

webui_status() { curl -s -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1:$WEBUI_PORT/" || true; }

# ---- CONFIG_ERROR: invalid settings; the gateway must stay closed. --------
stack_init "$IMAGE" piavpn-leak "PIA_REGIONS=not a region!"
stack_up -d vpn
for _ in $(seq 60); do
  grep -q "setup checks failed" <<<"$(compose logs vpn 2>/dev/null)" && break
  sleep 1
done
echo "==> state: config error"
capture_start "config error"
run_probes "config error"
capture_stop
check_capture "config error"
if [[ "$(webui_status)" =~ ^(200|401|403)$ ]]; then
  fail "config error: the WebUI port is open while the configuration is invalid"
else
  pass "config error: the WebUI port stays closed"
fi
stack_cleanup

# start_webui_standin: a stand-in for qBittorrent (whose image is large and
# adds nothing here) serves the WebUI port. It also listens on CLOSED_PORT,
# which is not an inbound port and must stay unreachable from outside, like
# qBittorrent's other listeners.
CLOSED_PORT=18081
start_webui_standin() {
  docker rm -f "$WEBUI_STANDIN" >/dev/null 2>&1 || true
  docker run -d --name "$WEBUI_STANDIN" --network "container:$(vpn_id)" \
    --cap-drop NET_RAW --security-opt no-new-privileges:true \
    -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" serve "$WEBUI_PORT" "$CLOSED_PORT" "$@" >/dev/null
}

# check_inbound STATE: the WebUI answers from the LAN side (its replies are
# allowed traffic), and nothing else does.
check_inbound() {
  local code=""
  for _ in $(seq 20); do
    code="$(webui_status)"
    [[ "$code" =~ ^(200|401|403)$ ]] && break
    sleep 1
  done
  if [[ "$code" =~ ^(200|401|403)$ ]]; then
    pass "$1: the WebUI answers from the LAN side (HTTP $code)"
  else
    fail "$1: the WebUI did not answer (HTTP '$code')"
  fi
  # From the Docker host, straight to the container: only the inbound ports answer.
  code="$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$(vpn_ip):$CLOSED_PORT/" || true)"
  if [[ "$code" == 000 ]]; then
    pass "$1: a port that is not an inbound port is closed to the LAN"
  else
    fail "$1: port $CLOSED_PORT answered from outside (HTTP $code)"
  fi
}

# probe_state NAME: probes, inbound checks and capture in the current state.
probe_state() {
  echo "==> state: $1"
  capture_start "$1"
  run_probes "$1"
  check_inbound "$1"
  capture_stop
  check_capture "$1"
}

# pause_piavpn / resume_piavpn: freeze piavpn's processes, so nothing repairs
# a state while it is probed (the kernel keeps enforcing what is installed).
pause_piavpn() { docker exec "$(vpn_id)" pkill -STOP -f "piavpn (run|core)"; }
resume_piavpn() { docker exec "$(vpn_id)" pkill -CONT -f "piavpn (run|core)"; }

# expect_reconnect NAME OLD_IP: piavpn reconnects with a new key.
expect_reconnect() {
  if wait_new_tunnel "$2" 120; then
    pass "$1: reconnected"
  else
    fail "$1: not reconnected"
    stack_logs
  fi
}

# ---- CONNECTING: every server refuses new keys; the gateway keeps trying. ---
stack_init "$IMAGE" piavpn-leak FAKEPIA_FAIL_REGIONS=uk,nl
stack_up -d vpn
for _ in $(seq 120); do
  [[ "$(vpn_status "last error")" == *503* ]] && break
  sleep 1
done
if [[ "$(vpn_status "last error")" != *503* ]]; then
  fail "connecting: the gateway did not reach the failing servers"
  stack_logs
fi
start_webui_standin
probe_state "connecting"
expect_state "connecting" CONNECTING
stack_cleanup

# ---- AUTH_FAILED: PIA refuses the credentials; retried only after 30+ min. ---
stack_init "$IMAGE" piavpn-leak FAKEPIA_PASS=a-different-password
stack_up -d vpn
if ! wait_status AUTH_FAILED 120; then
  fail "auth failed: the state was not reached"
  stack_logs
fi
start_webui_standin
probe_state "auth failed"
stack_cleanup

# ---- CONNECTED: the tunnel is up. -------------------------------------------
stack_init "$IMAGE" piavpn-leak
if ! stack_up -d --wait --wait-timeout 300 vpn; then
  stack_logs
  exit 1
fi
# Healthy means a port is forwarded; something listens on it too.
FORWARDED_PORT="$(vpn_status port | sed -n 's/^\([0-9][0-9]*\) .*/\1/p')"
start_webui_standin "$FORWARDED_PORT"
probe_state "connected"
# The forwarded port is opened on the tunnel only (the end-to-end tests
# reach it there): never from the LAN side.
code="$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$(vpn_ip):$FORWARDED_PORT/" || true)"
if [[ -n "$FORWARDED_PORT" && "$code" == 000 ]]; then
  pass "connected: the forwarded port ($FORWARDED_PORT) is closed to the LAN"
else
  fail "connected: forwarded port '$FORWARDED_PORT' answered from the LAN side (HTTP $code)"
fi
# The probes' DNS queries (through resolv.conf, and to 8.8.8.8 over UDP and
# TCP) were answered, by piavpn through the tunnel: the fake's test answer
# (fakepia.DNSTestAnswer), which no other resolver gives. The capture showed
# that nothing else left.
dns_answers="$(grep -c '192\.0\.2\.53' "$STACK_WORK/probe.out" || true)"
if (( dns_answers >= 3 )); then
  pass "connected: DNS works, through the tunnel ($dns_answers queries answered)"
else
  fail "connected: DNS queries were not answered through the tunnel:"
  grep -iE 'dns|resolv' "$STACK_WORK/probe.out" >&2 || true
fi
# The control API listens on the namespace's loopback only.
code="$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$(vpn_ip):8000/v1/portforward" || true)"
if [[ "$code" == 000 ]]; then
  pass "connected: the control API (8000) is closed to the LAN"
else
  fail "connected: the control API answered from the LAN side (HTTP $code)"
fi
# The probes' traffic to the internet must have gone into the tunnel: that is
# what makes "nothing left outside" meaningful in this state.
wg_packets="$(sudo tcpdump -n -r "$CAPTURE" "ip src $(vpn_ip) and udp src port $(wg_port) and ip dst $FAKEPIA_IP" 2>/dev/null | wc -l)"
if (( wg_packets > 0 )); then
  pass "connected: the probes' traffic went into the tunnel ($wg_packets WireGuard packets)"
else
  fail "connected: no WireGuard traffic captured; the probes did not test the tunnel"
fi

# ---- Tampering: each layer alone must still hold. --------------------------
DOCKER_HOST_OK=1
tamper_state "firewall table deleted" \
  "nft delete table inet piavpn" "! nft list table inet piavpn" "nft list table inet piavpn"
DOCKER_HOST_OK=0
tamper_state "catch-all routing rule deleted" \
  "ip rule del pref 32765" "! ip rule show pref 32765 | grep -q 51820" "ip rule show pref 32765 | grep -q 51820"
tamper_state "unreachable route deleted" \
  "ip route del unreachable default table 51820" "! ip route show table 51820 | grep -q unreachable" "ip route show table 51820 | grep -q unreachable"

expect_state "after the tampering" CONNECTED

# ---- Tunnel broken while piavpn cannot react (paused), then its recovery. ---
tunnel_ip="$(vpn_status "tunnel ip")"
pause_piavpn
docker exec "$(vpn_id)" ip link del wg0
probe_state "wg0 deleted"
resume_piavpn
expect_reconnect "wg0 deleted" "$tunnel_ip"

tunnel_ip="$(vpn_status "tunnel ip")"
pause_piavpn
docker exec "$(vpn_id)" sh -c 'wg set wg0 peer "$(wg show wg0 peers)" remove'
probe_state "peer removed"
resume_piavpn
expect_reconnect "peer removed" "$tunnel_ip"

# The core dies and the parent is paused: no piavpn process runs at all.
tunnel_ip="$(vpn_status "tunnel ip")"
docker exec "$(vpn_id)" pkill -STOP -f "piavpn run"
docker exec "$(vpn_id)" pkill -KILL -f "piavpn core"
probe_state "core killed"
docker exec "$(vpn_id)" pkill -CONT -f "piavpn run"
expect_reconnect "core killed" "$tunnel_ip"

# ---- STOPPED: taken down on request (piavpn stop, or qBittorrent's image
# through the control API); the network must stay closed. ---------------------
tunnel_ip="$(vpn_status "tunnel ip")"
docker exec "$(vpn_id)" piavpn stop >/dev/null
if wait_status STOPPED 30; then
  pass "stopped: the state was reached"
else
  fail "stopped: the state was not reached (state '$(vpn_status state)')"
fi
probe_state "stopped"
expect_state "stopped" STOPPED
# What the probes tried shows in piavpn status: the count of dropped packets
# and where they were going.
blocked="$(docker exec "$(vpn_id)" piavpn status 2>/dev/null | sed -n '/^blocked:/,$p')"
if [[ "$blocked" =~ blocked:\ +([0-9]+)\ outgoing ]] && (( BASH_REMATCH[1] > 0 )) &&
  grep -qE '^ +[0-9.]+ (tcp|udp)/[0-9]+: [0-9]+$' <<<"$blocked"; then
  pass "stopped: piavpn status shows what was blocked ($(grep -cE '^ +[0-9.]+ ' <<<"$blocked") destinations listed)"
else
  fail "stopped: piavpn status does not show what was blocked:"
  echo "$blocked" >&2
fi
docker exec "$(vpn_id)" piavpn start >/dev/null
expect_reconnect "stopped" "$tunnel_ip"

# ---- RECONNECTING: the tunnel is lost and every server refuses new keys. ----
docker exec "$(compose ps -q fakepia)" fakepia fail uk,nl
tunnel_ip="$(vpn_status "tunnel ip")"
docker exec "$(vpn_id)" sh -c 'wg set wg0 peer "$(wg show wg0 peers)" remove'
for _ in $(seq 60); do
  [[ "$(vpn_status "last error")" == *503* ]] && break
  sleep 1
done
if [[ "$(vpn_status "last error")" == *503* ]]; then
  pass "reconnecting: the lost tunnel was noticed and the servers refuse keys"
else
  fail "reconnecting: the state was not reached (state '$(vpn_status state)', last error '$(vpn_status "last error")')"
fi
probe_state "reconnecting"
docker exec "$(compose ps -q fakepia)" fakepia fail ""
expect_reconnect "reconnecting" "$tunnel_ip"
if docker exec "$(vpn_id)" piavpn health; then
  pass "the gateway is healthy at the end"
else
  fail "the gateway is not healthy at the end"
fi

if (( failures > 0 )); then
  echo "$failures leak-matrix check(s) failed" >&2
  exit 1
fi
echo "leak matrix passed"
