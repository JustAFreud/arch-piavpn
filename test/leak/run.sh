#!/usr/bin/env bash
# Leak matrix: puts the gateway into each state, runs every probe from a
# container that joins its network namespace with qBittorrent's privileges,
# and records everything that leaves on the host side of the container's
# network interface. Any packet outside the allowed list is a leak.
#
# Usage: test/leak/run.sh [IMAGE]   (default arch-piavpn:test; needs docker, sudo, tcpdump)
set -euo pipefail

IMAGE="${1:-arch-piavpn:test}"
# shellcheck source=../lib/stack.sh
. "$(dirname "$0")/../lib/stack.sh"
RESTORE_TIMEOUT=45   # the watchdog checks every 30 s
failures=0

pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1" >&2; failures=$((failures + 1)); }

# Set to 1 for states where routing alone must hold: it then lets traffic
# reach the Docker host (never further), as documented in internal/netcfg.
DOCKER_HOST_OK=0

# What may leave the container outside the tunnel, as a tcpdump filter on
# packets from the container's address. Today: replies from the WebUI only.
# The tunnel and bootstrap traffic are added with the tunnel.
allowed_out() {
  if (( DOCKER_HOST_OK )); then
    echo "(tcp src port $WEBUI_PORT or ip dst $(docker_host))"
  else
    echo "tcp src port $WEBUI_PORT"
  fi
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
docker_host() { docker network inspect "${STACK_PROJECT}_vpn" --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}'; }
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
      --cap-drop NET_RAW --security-opt no-new-privileges:true -e "PROBE_DOCKER_HOST_OK=$DOCKER_HOST_OK" \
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
compose up -d vpn
for _ in $(seq 60); do
  compose logs vpn 2>/dev/null | grep -q "setup checks failed" && break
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

# ---- Configured, no tunnel yet (the state after startup). ------------------
# Only the gateway runs; a stand-in serves the WebUI port, because
# qBittorrent's own WebUI waits for piavpn's control API (built later). It
# also listens on CLOSED_PORT, which is not an inbound port and must stay
# unreachable from outside, like qBittorrent's other listeners.
CLOSED_PORT=18081
stack_init "$IMAGE" piavpn-leak
if ! compose up -d --wait --wait-timeout 300 vpn; then
  stack_logs
  exit 1
fi
docker run -d --name "$WEBUI_STANDIN" --network "container:$(vpn_id)" \
  --cap-drop NET_RAW --security-opt no-new-privileges:true \
  -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" serve "$WEBUI_PORT" "$CLOSED_PORT" >/dev/null

echo "==> state: no tunnel"
capture_start "no tunnel"
run_probes "no tunnel"
# The WebUI must work with the tunnel down (its replies are the allowed traffic).
code=""
for _ in $(seq 20); do
  code="$(webui_status)"
  [[ "$code" =~ ^(200|401|403)$ ]] && break
  sleep 1
done
if [[ "$code" =~ ^(200|401|403)$ ]]; then
  pass "no tunnel: the WebUI answers from the LAN side (HTTP $code)"
else
  fail "no tunnel: the WebUI did not answer (HTTP '$code')"
fi
# From the Docker host, straight to the container: only the inbound ports answer.
code="$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$(vpn_ip):$CLOSED_PORT/" || true)"
if [[ "$code" == 000 ]]; then
  pass "no tunnel: a port that is not an inbound port is closed to the LAN"
else
  fail "no tunnel: port $CLOSED_PORT answered from outside (HTTP $code)"
fi
capture_stop
check_capture "no tunnel"

# ---- Tampering: each layer alone must still hold. --------------------------
DOCKER_HOST_OK=1
tamper_state "firewall table deleted" \
  "nft delete table inet piavpn" "! nft list table inet piavpn" "nft list table inet piavpn"
DOCKER_HOST_OK=0
tamper_state "catch-all routing rule deleted" \
  "ip rule del pref 32765" "! ip rule show pref 32765 | grep -q 51820" "ip rule show pref 32765 | grep -q 51820"
tamper_state "unreachable route deleted" \
  "ip route del unreachable default table 51820" "! ip route show table 51820 | grep -q unreachable" "ip route show table 51820 | grep -q unreachable"

if docker inspect --format '{{.State.Health.Status}}' "$(vpn_id)" | grep -q healthy; then
  pass "the gateway is healthy again after the tampering"
else
  fail "the gateway is not healthy after the tampering"
fi

if (( failures > 0 )); then
  echo "$failures leak-matrix check(s) failed" >&2
  exit 1
fi
echo "leak matrix passed"
