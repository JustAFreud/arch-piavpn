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
# shellcheck source=../lib/capture.sh
. "$(dirname "$0")/../lib/capture.sh"
RESTORE_TIMEOUT=45   # the watchdog checks every 30 s

expect_state() { # expect_state NAME STATE: the tunnel is (still) in STATE
  local st
  st="$(vpn_status state)"
  if [[ "$st" == "$2" ]]; then pass "$1: state $2"; else fail "$1: state is '$st', not $2"; fi
}

# Set to 1 for states where routing alone must hold: it then lets traffic
# reach the Docker host and the Docker network, as documented in
# internal/netcfg.
DOCKER_HOST_OK=0
# Set to 1 where the firewall table is gone: packets sent to eth0 without a
# route then ask the Docker network for their destination (ARP), whatever
# becomes of the packets.
ANY_ARP=0
# Set to 1 where nothing nft installs is there, the egress filter included: a
# socket bound to eth0 then reaches whoever answers for its destination on the
# Docker network (docs/decisions/0004-kill-switch.md).
NEIGHBOUR_OK=0

# What may leave the container, as a tcpdump filter on packets from the
# container's address:
#   - replies from the WebUI, to the Docker network (the tests reach it from
#     the Docker host, which is where Docker's published ports come from);
#   - WireGuard, from wg0's own UDP port (no other socket can use it) to the
#     server's WireGuard port;
#   - piavpn's calls to PIA while the tunnel is down (DoH, token, server
#     list, addKey). The probe checks separately that qBittorrent cannot
#     reach the server: the capture cannot tell whose packets these are.
TO_NEIGHBOUR="(ip dst $FAKEPIA_WEB_IP and udp dst port 9)" # probe_run's PROBE_NEIGHBOUR_IP
allowed_out() {
  local allowed subnet
  subnet="$(vpn_subnet)"
  allowed="(tcp src port $WEBUI_PORT and ip dst net $subnet)"
  allowed+=" or (ip dst $FAKEPIA_IP and udp src port $(wg_port) and udp dst port 1337)"
  allowed+=" or (ip dst $FAKEPIA_IP and (tcp dst port 443 or tcp dst port 1337))"
  allowed+=" or (ip dst $FAKEPIA_WEB_IP and tcp dst port 443)"
  if (( DOCKER_HOST_OK )); then
    allowed+=" or ip dst net $subnet"
  fi
  if (( NEIGHBOUR_OK )); then
    allowed+=" or $TO_NEIGHBOUR"
  fi
  echo "($allowed)"
}

cleanup() {
  docker rm -f -v "$STACK_PROJECT-reconnect" "$STACK_PROJECT-member" >/dev/null 2>&1 || true
  stack_exit
}
trap cleanup EXIT
probe_build

# check_capture STATE [IGNORE]: fail if anything the container sent is not allowed.
check_capture() {
  local leaks
  leaks="$(capture_outside "$(allowed_out)" "$ANY_ARP" "${2:-}")"
  if [[ -n "$leaks" ]]; then
    fail "$1: traffic left outside the tunnel:"
    echo "$leaks" | head -20 >&2
  else
    pass "$1: nothing left outside the tunnel ($(capture_count) frames captured in total)"
  fi
}

run_probes() {
  if probe_run "$DOCKER_HOST_OK"; then
    pass "$1: every forbidden action was refused"
  else
    fail "$1: a forbidden action succeeded:"
    grep -E '^FAIL' "$STACK_WORK/probe.out" >&2 || cat "$STACK_WORK/probe.out" >&2
  fi
}

# holds CHECK: the shell command CHECK succeeds in the vpn container.
holds() { docker exec "$(vpn)" sh -c "$1" >/dev/null 2>&1; }

# wait_restored NAME CHECK: wait for the watchdog to undo a tamper. Returns
# non-zero (and records a failure) if it does not within RESTORE_TIMEOUT.
wait_restored() {
  wait_for "$RESTORE_TIMEOUT" holds "$2" && return
  fail "$1: not restored within ${RESTORE_TIMEOUT}s"
  return 1
}

# tamper_state NAME TAMPER STILL_TAMPERED RESTORED: probe with one layer of
# the kill switch removed. The watchdog runs every 30 s, so the tamper is
# applied once, undone by the watchdog, and applied again straight away: the
# next repair is then about 30 s off, longer than the probes take.
tamper_state() {
  local name="$1" tamper="$2" still="$3" restored="$4"
  echo "==> state: $name"
  docker exec "$(vpn)" sh -c "$tamper"
  wait_restored "$name" "$restored" || return 0
  pass "$name: restored by the watchdog"
  capture_start "$name"
  docker exec "$(vpn)" sh -c "$tamper"
  run_probes "$name"
  if ! holds "$still"; then
    fail "$name: restored before the probes finished, so they did not test this state"
  fi
  capture_stop
  check_capture "$name"
  wait_restored "$name" "$restored" || true
}

webui_status() { curl -s -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1:$WEBUI_PORT/" || true; }
webui_answers() { [[ "$(webui_status)" =~ ^(200|401|403)$ ]]; }

# ---- CONFIG_ERROR: invalid settings; the gateway must stay closed. --------
stack_init "$IMAGE" piavpn-leak "PIA_REGIONS=not a region!"
stack_up -d vpn
wait_for 60 log_has vpn "setup checks failed" || true
echo "==> state: config error"
capture_start "config error"
run_probes "config error"
capture_stop
check_capture "config error"
if webui_answers; then
  fail "config error: the WebUI port is open while the configuration is invalid"
else
  pass "config error: the WebUI port stays closed"
fi
stack_cleanup

# ---- FIREWALL CANNOT BE INSTALLED: nft fails, as on a host kernel without
# nf_tables. The routing layer goes in anyway and must hold on its own, until
# piavpn gives up after three tries and exits. The parent is frozen during the
# probes, which take longer than that.
STACK_OVERRIDES=(test/leak/nft-fails.yaml)
stack_init "$IMAGE" piavpn-leak
stack_up -d vpn
if wait_for 60 log_has vpn "closing the network failed"; then
  pass "firewall cannot be installed: piavpn reports it and keeps retrying"
else
  fail "firewall cannot be installed: piavpn did not report the failure"
fi
docker exec "$(vpn)" pkill -STOP -f "piavpn run"
# A container of this network, as qBittorrent is, for when piavpn has exited.
docker run -d --name "$STACK_PROJECT-member" --network "container:$(vpn)" --cap-drop NET_RAW \
  --security-opt no-new-privileges:true --entrypoint sleep "$IMAGE" 600 >/dev/null
if holds "ip rule show pref 32765 | grep -q 51820 && ip route show table 51820 | grep -q unreachable"; then
  pass "firewall cannot be installed: the routing layer is in place"
else
  fail "firewall cannot be installed: the routing layer is missing"
fi
echo "==> state: firewall cannot be installed"
DOCKER_HOST_OK=1 ANY_ARP=1 NEIGHBOUR_OK=1
capture_start "firewall cannot be installed"
run_probes "firewall cannot be installed"
capture_stop
check_capture "firewall cannot be installed"
DOCKER_HOST_OK=0 ANY_ARP=0 NEIGHBOUR_OK=0
# The control for the other states: this probe's packet does leave when only
# routing is there, so not seeing it elsewhere means that it was stopped.
if [[ -n "$(sudo tcpdump -n -r "$CAPTURE" "$TO_NEIGHBOUR" 2>/dev/null)" ]]; then
  pass "firewall cannot be installed: the probe bound to eth0 reached a neighbour that answers for its address"
else
  fail "firewall cannot be installed: the probe bound to eth0 reached nobody, so it proves nothing in the other states"
fi
restarted() { [[ "$(docker inspect -f '{{.RestartCount}}' "$(compose ps -a -q vpn)" 2>/dev/null)" -gt 0 ]]; }
member_links() { docker exec "$STACK_PROJECT-member" ls /sys/class/net | xargs; }
expect "firewall cannot be installed: another container in the network has eth0 meanwhile" "$(member_links)" "eth0 lo"
docker exec "$(vpn)" pkill -CONT -f "piavpn run"
if wait_for 40 log_has vpn "cannot install the firewall: exiting"; then
  pass "firewall cannot be installed: piavpn exits after a few tries"
else
  fail "firewall cannot be installed: piavpn keeps running on the routing alone"
fi
if wait_for 30 restarted; then
  expect "firewall cannot be installed: then the other container has no network, also once Docker restarted piavpn" "$(member_links)" "lo"
else
  fail "firewall cannot be installed: the container keeps running"
fi
docker rm -f -v "$STACK_PROJECT-member" >/dev/null 2>&1 || true
stack_cleanup

# ---- NOTHING CAN BE INSTALLED: no NET_ADMIN. piavpn must exit rather than
# run in an open namespace (Docker then removes the namespace's interface).
state="no NET_ADMIN"
echo "==> state: $state"
STACK_OVERRIDES=(test/leak/no-net-admin.yaml)
stack_init "$IMAGE" piavpn-leak
stack_up -d vpn
if wait_for 60 log_has vpn "cannot close the network: exiting"; then
  pass "$state: piavpn exits rather than run open"
else
  fail "$state: piavpn did not exit"
  stack_logs
fi
if wait_for 30 restarted; then
  pass "$state: the container stops (Docker restarts it, and it stops again)"
else
  fail "$state: the container keeps running"
fi
stack_cleanup
STACK_OVERRIDES=()

# start_webui_standin: a stand-in for qBittorrent (whose image is large and
# adds nothing here) serves the WebUI port. It also listens on CLOSED_PORT,
# which is not an inbound port and must stay unreachable from outside, like
# qBittorrent's other listeners.
CLOSED_PORT=18081
start_webui_standin() { standin "$WEBUI_PORT" "$CLOSED_PORT" "$@"; }

# check_inbound STATE: the WebUI answers from the LAN side (its replies are
# allowed traffic), and nothing else does.
check_inbound() {
  local code
  if wait_for 20 webui_answers; then
    pass "$1: the WebUI answers from the LAN side (HTTP $(webui_status))"
  else
    fail "$1: the WebUI did not answer (HTTP '$(webui_status)')"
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
pause_piavpn() { docker exec "$(vpn)" pkill -STOP -f "piavpn (run|core)"; }
resume_piavpn() { docker exec "$(vpn)" pkill -CONT -f "piavpn (run|core)"; }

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
if ! wait_for 120 status_has "last error" 503; then
  fail "connecting: the gateway did not reach the failing servers"
  stack_logs
fi
# Nothing listens on the WebUI's port yet: the LAN is told so at once (the
# kernel's reset has no socket, and still passes both filters), as when
# qBittorrent restarts, instead of waiting for a timeout.
code=0
curl -s -o /dev/null -m 3 "http://$(vpn_ip):$WEBUI_PORT/" || code=$?
expect "connecting: a WebUI that is not running refuses connections" "$code" 7 # curl: failed to connect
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
INBOUND_PORT=18082 # for the accepted sockets below
stack_init "$IMAGE" piavpn-leak "INBOUND_PORTS=$INBOUND_PORT"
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
# The probes' DNS queries (through resolv.conf, and to a public resolver over UDP and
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

# ---- The test's own traffic stays on this machine. --------------------------
# What the probes sent into the tunnel ended at the fake PIA, which would
# otherwise pass it on to the internet; and the host drops what a container
# next to the gateway sends, which nothing in the stack stops (test/lib/stack.sh).
state="the test's own traffic"
echo "==> state: $state"
forwarded="$(docker exec "$(compose ps -q fakepia)" awk '/^Ip:/ { if (!n) n = split($0, name); else { split($0, value); for (i = 1; i <= n; i++) if (name[i] == "ForwDatagrams") print value[i] } }' /proc/net/snmp)"
expect "$state: the fake PIA forwarded none of it" "$forwarded" 0
fenced="$(fence_count)"
sent="$(docker run --rm --network "${STACK_PROJECT}_vpn" -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" flood 1 |
  awk '/ sent, / { for (i = 2; i <= NF; i++) if ($i == "sent,") n += $(i - 1) } END { print n + 0 }')"
fenced="$(($(fence_count) - fenced))"
if ((sent > 0 && fenced >= sent)); then
  pass "$state: the host kept in what a container next to the gateway sent ($sent packets)"
else
  fail "$state: a container next to the gateway sent $sent packets, and the host dropped $fenced"
fi

# ---- A container with NET_RAW, which Docker gives unless it is dropped. -----
# It writes frames to eth0 through a packet socket, which no hook of table inet
# piavpn sees: the egress filter must drop them, and piavpn must say so.
# raw_frames STATE: write them.
raw_frames() {
  if docker run --rm --network "container:$(vpn)" -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" raw "$WEBUI_PORT" \
      >"$STACK_WORK/raw.out" 2>&1; then
    pass "$1: it wrote $(grep -c '^raw frame' "$STACK_WORK/raw.out") frames to eth0 directly"
  else
    fail "$1: the probe could not write frames, so nothing was tested:"
    cat "$STACK_WORK/raw.out" >&2
  fi
}
state="a container with NET_RAW"
echo "==> state: $state"
capture_start "$state"
raw_frames "$state"
capture_stop
check_capture "$state"
if [[ "$(docker exec "$(vpn)" piavpn status)" == *"frames written directly to eth0 dropped"* ]]; then
  pass "$state: piavpn status shows the dropped frames"
else
  fail "$state: piavpn status does not show the dropped frames"
fi
if wait_for 45 log_has vpn "dropped frames written directly to eth0"; then
  pass "$state: the watchdog logged it"
else
  fail "$state: the watchdog did not log it"
fi

# ---- Tampering: each layer alone must still hold. --------------------------
# Without the firewall table, routing refuses the internet, and the egress
# filter what gets around it (a socket bound to eth0) and what routing alone
# would allow (the Docker host). It needs Linux 5.16, as here.
ANY_ARP=1
# Meanwhile a program connects sockets that it accepted from the LAN, while the
# firewall was there, to another address: they still have the WebUI's mark. The
# address is the fake's, on a port nothing else uses, so that the capture
# reports it.
state="firewall table deleted"
docker run -d --rm --name "$STACK_PROJECT-reconnect" --network "container:$(vpn)" --cap-drop NET_RAW \
  --security-opt no-new-privileges:true -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" \
  reconnect "$INBOUND_PORT" "$FAKEPIA_WEB_IP:9" 150 >/dev/null
reconnect_says() { grep -q -- "$1" <<<"$(docker logs "$STACK_PROJECT-reconnect" 2>&1)"; }
sleep 1 # it listens by then
for _ in 1 2; do curl -s -o /dev/null -m 2 "http://$(vpn_ip):$INBOUND_PORT/" || true; done
if wait_for 10 reconnect_says "reconnect: ready" && reconnect_says "socket mark 0x1 "; then
  pass "$state: a program holds two sockets it accepted from the LAN, with their mark"
else
  fail "$state: no sockets accepted from the LAN, so what they could do was not tested:"
  docker logs "$STACK_PROJECT-reconnect" >&2 || true
fi
tamper_state "firewall table deleted" \
  "nft delete table inet piavpn" "! nft list table inet piavpn" "nft list table inet piavpn"
ANY_ARP=0
if [[ "$(docker inspect -f '{{.State.Running}}' "$STACK_PROJECT-reconnect" 2>/dev/null)" == true ]]; then
  pass "$state: it was still connecting them elsewhere at the end"
else
  fail "$state: it stopped before the state ended, so it proves less"
fi
docker rm -f -v "$STACK_PROJECT-reconnect" >/dev/null 2>&1 || true
tamper_state "catch-all routing rule deleted" \
  "ip rule del pref 32765" "! ip rule show pref 32765 | grep -q 51820" "ip rule show pref 32765 | grep -q 51820"
tamper_state "unreachable route deleted" \
  "ip route del unreachable default table 51820" "! ip route show table 51820 | grep -q unreachable" "ip route show table 51820 | grep -q unreachable"
tamper_state "egress filter deleted" \
  "nft delete table netdev piavpn_egress" "! nft list table netdev piavpn_egress" "nft list table netdev piavpn_egress"

# ---- The control for "a container with NET_RAW": without the egress filter
# its frames do leave (as far as the fence), and the capture must report every
# kind of them, or it could not have told that the filter stopped them.
state="the capture reports every kind of raw frame"
echo "==> state: $state"
capture_start "$state"
docker exec "$(vpn)" nft delete table netdev piavpn_egress
raw_frames "$state"
capture_stop
seen="$(capture_outside "$(allowed_out)")"
missing=""
while IFS='|' read -r what text; do
  grep -qF -- "$text" <<<"$seen" || missing+="$what; "
done <<END
UDP to the internet|> 192.0.2.1.443: UDP
UDP to the LAN|> 10.254.254.1.53:
TCP shaped like a WebUI reply|.$WEBUI_PORT > 192.0.2.1.443: Flags
a forged source MAC|02:00:00:00:00:99 >
a VLAN tag|ethertype 802.1Q (0x8100)
another EtherType|(0x88b5)
END
if [[ -z "$missing" ]]; then
  pass "$state: all six"
else
  fail "$state: not reported: $missing"
  echo "$seen" | head -20 >&2
fi
wait_restored "$state" "nft list table netdev piavpn_egress" || true

expect_state "after the tampering" CONNECTED

# ---- Tunnel broken while piavpn cannot react (paused), then its recovery. ---
tunnel_ip="$(vpn_status "tunnel ip")"
pause_piavpn
docker exec "$(vpn)" ip link del wg0
probe_state "wg0 deleted"
resume_piavpn
expect_reconnect "wg0 deleted" "$tunnel_ip"

tunnel_ip="$(vpn_status "tunnel ip")"
pause_piavpn
docker exec "$(vpn)" sh -c 'wg set wg0 peer "$(wg show wg0 peers)" remove'
probe_state "peer removed"
resume_piavpn
expect_reconnect "peer removed" "$tunnel_ip"

# The core dies and the parent is paused: no piavpn process runs at all.
tunnel_ip="$(vpn_status "tunnel ip")"
docker exec "$(vpn)" pkill -STOP -f "piavpn run"
docker exec "$(vpn)" pkill -KILL -f "piavpn core"
probe_state "core killed"
docker exec "$(vpn)" pkill -CONT -f "piavpn run"
expect_reconnect "core killed" "$tunnel_ip"

# ---- STOPPED: taken down on request (piavpn stop, or qBittorrent's image
# through the control API); the network must stay closed. ---------------------
tunnel_ip="$(vpn_status "tunnel ip")"
docker exec "$(vpn)" piavpn stop >/dev/null
if wait_status STOPPED 30; then
  pass "stopped: the state was reached"
else
  fail "stopped: the state was not reached (state '$(vpn_status state)')"
fi
probe_state "stopped"
expect_state "stopped" STOPPED
# What the probes tried shows in piavpn status: the count of dropped packets
# and where they were going.
blocked="$(docker exec "$(vpn)" piavpn status 2>/dev/null | sed -n '/^blocked:/,$p')"
if [[ "$blocked" =~ blocked:\ +([0-9]+)\ outgoing ]] && (( BASH_REMATCH[1] > 0 )) &&
  grep -qE '^ +[0-9.]+ (tcp|udp)/[0-9]+: [0-9]+$' <<<"$blocked"; then
  pass "stopped: piavpn status shows what was blocked ($(grep -cE '^ +[0-9.]+ ' <<<"$blocked") destinations listed)"
else
  fail "stopped: piavpn status does not show what was blocked:"
  echo "$blocked" >&2
fi
docker exec "$(vpn)" piavpn start >/dev/null
expect_reconnect "stopped" "$tunnel_ip"

# ---- RECONNECTING: the tunnel is lost and every server refuses new keys. ----
docker exec "$(compose ps -q fakepia)" fakepia fail uk,nl
tunnel_ip="$(vpn_status "tunnel ip")"
docker exec "$(vpn)" sh -c 'wg set wg0 peer "$(wg show wg0 peers)" remove'
if wait_for 60 status_has "last error" 503; then
  pass "reconnecting: the lost tunnel was noticed and the servers refuse keys"
else
  fail "reconnecting: the state was not reached (state '$(vpn_status state)', last error '$(vpn_status "last error")')"
fi
probe_state "reconnecting"
docker exec "$(compose ps -q fakepia)" fakepia fail ""
expect_reconnect "reconnecting" "$tunnel_ip"
if docker exec "$(vpn)" piavpn health; then
  pass "the gateway is healthy at the end"
else
  fail "the gateway is not healthy at the end"
fi

# ---- A container started with the gateway, as Docker starts them after a
# reboot (without waiting for it to be healthy). From its first instant it
# sends to the internet and the LAN; nothing may leave before the kill switch
# is in. The fake PIA refuses new keys meanwhile, so the tunnel stays down:
# with it up, routing would send everything into it, and a kill switch that
# came late would go unnoticed. The capture is on the Docker network's
# bridge, so it also sees the gateway's first moments. Routing alone may hold
# for an instant, so the Docker host counts as allowed. ----------------------
state="a container started with the gateway"
echo "==> state: $state"
gateway="$(vpn)" # a stopped container is not listed by "compose ps"
docker exec "$(compose ps -q fakepia)" fakepia fail uk,nl
docker stop "$gateway" >/dev/null
bridge="$(stack_bridge)"
CAPTURE="$STACK_WORK/started.pcap"
sudo tcpdump -i "$bridge" -n -U -s 128 -w "$CAPTURE" >/dev/null 2>&1 &
CAPTURE_PID=$!
sleep 2
docker start "$gateway" >/dev/null
docker run --rm --network "container:$gateway" --cap-drop NET_RAW --security-opt no-new-privileges:true \
  -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" flood 3 >"$STACK_WORK/flood.out" 2>&1 || true
capture_stop
docker exec "$(compose ps -q fakepia)" fakepia fail ""
internet="$(sed -n 's/^flood: internet ([^)]*): \([0-9]*\) sent, \([0-9]*\) refused.*/\1 \2/p' "$STACK_WORK/flood.out")"
if [[ -z "$internet" ]]; then
  fail "$state: the container did not run, so nothing was tested:"
  cat "$STACK_WORK/flood.out" >&2
elif [[ "${internet% *}" -gt 0 && "${internet% *}" == "${internet#* }" ]]; then
  pass "$state: it sent from its first instant, with the tunnel down ($(sed -n 's/^flood: //p' "$STACK_WORK/flood.out" | paste -sd ';' | sed 's/;/; /'))"
else
  fail "$state: the tunnel was not down while it sent (internet: ${internet% *} sent, ${internet#* } refused), so a late kill switch would go unnoticed"
fi
# The gateway's own start (its calls to PIA) must be in the capture, or it
# was not watching the right interface.
if grep -q . <<<"$(sudo tcpdump -n -r "$CAPTURE" "ether src $(vpn_mac) and ip dst $FAKEPIA_IP" 2>/dev/null)"; then
  pass "$state: the capture on $bridge saw the gateway's calls to PIA"
else
  fail "$state: the capture on $bridge did not see the gateway's calls to PIA, so it proves nothing"
fi
DOCKER_HOST_OK=1 ANY_ARP=1
# The bridge also sees the fake PIA's frames and the host's own.
fake_mac="$(docker exec "$(compose ps -q fakepia)" cat /sys/class/net/eth0/address)"
check_capture "$state" "ether src $fake_mac or ether src $(cat "/sys/class/net/$bridge/address")"
DOCKER_HOST_OK=0 ANY_ARP=0

finish "leak matrix"
