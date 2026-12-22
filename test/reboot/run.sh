#!/usr/bin/env bash
# Reboot test: the Docker daemon restarts ROUNDS times, as at a host reboot.
# Docker then starts the gateway, qBittorrent and other containers in its
# network together, without waiting for the gateway to be healthy. Two of
# them act from their first instant (test/reboot/compose.members.yaml):
#   - "flood" sends to the internet and the LAN every millisecond. Its first
#     send must be refused (or come so late that the tunnel is up), and
#     nothing it sends may be seen outside the tunnel (a capture on every
#     host interface);
#   - "squat" tries to take piavpn's own ports (DNS, the control API); it
#     must take none, and receive nothing.
# After each restart every container must be in the gateway's new network
# namespace, and the gateway must become healthy again. Each round prints the
# margin: when piavpn's routing was in (from then on nothing reaches the
# internet), when the network was fully closed, and when the first send came,
# in ms after the gateway's container started. qBittorrent, which waits for
# piavpn (compose.yaml), must start only after the network was closed.
#
# This restarts the Docker daemon, which stops every container on the
# machine, so it runs only where CI=true or PIAVPN_RESTART_DOCKER=yes.
#
# Usage: test/reboot/run.sh [IMAGE] [ROUNDS]   (default arch-piavpn:test-fakepia,
# 5; needs docker under systemd, sudo, tcpdump and go)
set -euo pipefail

IMAGE="${1:-arch-piavpn:test-fakepia}"
ROUNDS="${2:-5}"
if [[ "${CI:-}" != true && "${PIAVPN_RESTART_DOCKER:-}" != yes ]]; then
  echo "This test restarts the Docker daemon, which stops every container on this machine." >&2
  echo "It runs in CI; elsewhere, set PIAVPN_RESTART_DOCKER=yes." >&2
  exit 2
fi
# With live-restore, containers keep running while the daemon restarts, so a
# restart would not stand for a reboot.
if [[ "$(docker info --format '{{.LiveRestoreEnabled}}')" != false ]]; then
  echo "The Docker daemon has live-restore on (or cannot be asked): a restart would not stop the containers." >&2
  exit 2
fi
# shellcheck source=../lib/stack.sh
. "$(dirname "$0")/../lib/stack.sh"
CAPTURE_PID=""
cleanup() {
  [[ -z "$CAPTURE_PID" ]] || sudo kill -INT "$CAPTURE_PID" 2>/dev/null || true
  stack_exit
}
trap cleanup EXIT
probe_build

# What "flood" sends to (test/probe), from the vpn network's addresses: none
# of it may be seen outside the tunnel.
FLOOD_FILTER="udp and src net 203.0.113.0/24 and (dst host 192.0.2.1 or dst host 10.254.254.1)"

# capture_start NAME / capture_stop: record FLOOD_FILTER's packets on every
# host interface into $CAPTURE. Every interface, because a daemon restart
# gives the containers new veths.
capture_start() {
  CAPTURE="$STACK_WORK/$1.pcap"
  sudo tcpdump -i any -n -U -s 96 -w "$CAPTURE" "$FLOOD_FILTER" >/dev/null 2>&1 &
  CAPTURE_PID=$!
  sleep 2 # let tcpdump attach first
}
capture_stop() {
  sleep 1
  sudo kill -INT "$CAPTURE_PID" 2>/dev/null || true
  wait "$CAPTURE_PID" 2>/dev/null || true
  CAPTURE_PID=""
}
# captured: how many packets the capture holds; "unreadable" if it cannot be
# read, which must not pass for zero.
captured() {
  local out
  if ! out="$(sudo tcpdump -n -r "$CAPTURE" 2>/dev/null)"; then
    echo unreadable
    return
  fi
  grep -c . <<<"$out" || true
}

# logged_at SINCE TEXT: the time of the gateway's first line with TEXT. awk
# reads to the end: one that stopped early would leave docker logs a broken
# pipe (pipefail).
logged_at() {
  docker logs --since "$1" "$gateway" 2>&1 | awk -v text="$2" 'index($0, text) && !t { t = $1; sub(/^time=/, "", t) } END { print t }'
}
# ms FROM TO: milliseconds from one RFC 3339 time to another.
ms() { echo $((($(date -d "$2" +%s%N) - $(date -d "$1" +%s%N)) / 1000000)); }
started() { docker inspect -f '{{.State.StartedAt}}' "$1"; }
netns() { sudo readlink "/proc/$(docker inspect -f '{{.State.Pid}}' "$1")/ns/net"; }
is_healthy() { [[ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" == healthy ]]; }
# logged ID SINCE TEXT: the container's log since SINCE contains TEXT.
logged() { grep -q -- "$3" <<<"$(docker logs --since "$2" "$1" 2>&1)"; }
# The fake PIA's public addresses are routed on the host through its address
# on the vpn network (stack_up); again after a restart, in case the daemon
# recreated the bridge.
fake_routes() {
  sudo ip route replace "$FAKEPIA_IP/32" via "$FAKEPIA_LINK_IP" 2>/dev/null &&
    sudo ip route replace "$FAKEPIA_WEB_IP/32" via "$FAKEPIA_LINK_IP" 2>/dev/null
}

echo "==> start"
STACK_OVERRIDES=(test/reboot/compose.members.yaml)
stack_init "$IMAGE" piavpn-reboot "PROBE_DIR=$PROBE_DIR"
if ! stack_up -d --wait --wait-timeout 300 vpn qbittorrent flood squat; then
  stack_logs
  exit 1
fi
gateway="$(vpn)"
members=("$(compose ps -q qbittorrent)" "$(compose ps -q flood)" "$(compose ps -q squat)")
qbittorrent="${members[0]}" flood="${members[1]}" squat="${members[2]}"
pass "the gateway, qBittorrent and two members run"

echo "==> the capture sees what a container on the vpn network sends"
# A container outside the vpn namespace, on its network: nothing stops it,
# so the capture must see its sends, or it proves nothing.
capture_start control
docker run --rm --network "${STACK_PROJECT}_vpn" -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" flood 1 >/dev/null
capture_stop
control="$(captured)"
if [[ "$control" =~ ^[0-9]+$ ]] && ((control > 0)); then
  pass "the capture saw $control packets"
else
  fail "the capture saw nothing ($control) from a container nothing stops, so it proves nothing"
  exit 1
fi

margins=()
exercised=0
for round in $(seq 1 "$ROUNDS"); do
  echo "==> daemon restart $round of $ROUNDS"
  before="$(started "$gateway")"
  capture_start "round-$round"
  since="$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"
  sudo systemctl restart docker
  wait_for 30 fake_routes || fail "round $round: the fake PIA's routes could not be restored"
  if ! wait_for 60 logged "$flood" "$since" "^flood: internet" || ! wait_for 60 logged "$squat" "$since" "^squat: done"; then
    capture_stop
    fail "round $round: the members did not run after the restart"
    stack_logs
    continue
  fi
  capture_stop

  vpn_started="$(started "$gateway")"
  if [[ "$vpn_started" == "$before" ]]; then
    fail "round $round: the gateway was not restarted, so nothing was tested"
    continue
  fi
  # The first line of each kind is the parent's.
  routed="$(logged_at "$since" "routing installed")"
  closed="$(logged_at "$since" "network closed")"
  flood_log="$(docker logs --since "$since" "$flood" 2>&1)"
  first="$(sed -n 's/^flood: first send //p' <<<"$flood_log")"
  first_at="${first% *}" verdict="${first##* }"
  if [[ -z "$routed" || -z "$closed" || -z "$first" ]]; then
    fail "round $round: no 'routing installed' ('$routed'), 'network closed' ('$closed') or first send ('$first') in the logs"
    continue
  fi
  margin="$(ms "$routed" "$first_at")"
  margins+=("$margin")
  echo "      routing installed +$(ms "$vpn_started" "$routed") ms; network closed +$(ms "$vpn_started" "$closed") ms;" \
    "flood started +$(ms "$vpn_started" "$(started "$flood")") ms, first send +$(ms "$vpn_started" "$first_at") ms" \
    "($margin ms after the routing), $verdict"

  # A send the kernel accepts after the routing is in went into the tunnel, which
  # is up a moment later: a member that started late, on a busy machine. It
  # shows nothing about the race, and the capture below still decides whether
  # anything left.
  if [[ "$verdict" == refused ]]; then
    exercised=$((exercised + 1))
    pass "round $round: the first send was refused"
  elif ((margin < 0)); then
    exercised=$((exercised + 1))
    fail "round $round: the first send was accepted, before the kill switch was in"
  else
    echo "      the first send came late, with the tunnel up: this round did not test the race"
  fi
  leaked="$(captured)"
  if [[ "$leaked" == 0 ]]; then
    pass "round $round: nothing was seen outside the tunnel"
  else
    fail "round $round: $leaked packets were seen outside the tunnel"
    sudo tcpdump -n -r "$CAPTURE" 2>/dev/null | head -5 >&2 || true
  fi
  expect "round $round: the squatter took none of piavpn's ports, and received nothing" \
    "$(docker logs --since "$since" "$squat" 2>&1 | sed -n 's/^squat: done: //p')" "took 0, received 0"

  # The gateway restarted (above), so its namespace is new. A container
  # left in the old one would keep it alive, so its number, which the
  # kernel reuses once a namespace is gone, could not be the new one's.
  gateway_ns="$(netns "$gateway")"
  joined=0
  for m in "${members[@]}"; do
    if [[ "$(netns "$m")" == "$gateway_ns" ]]; then joined=$((joined + 1)); fi
  done
  if ((joined == ${#members[@]})); then
    pass "round $round: every container joined the gateway's new namespace"
  else
    fail "round $round: $joined of ${#members[@]} containers in the gateway's namespace ($gateway_ns)"
  fi
  if wait_for 180 is_healthy "$gateway"; then
    pass "round $round: the gateway is healthy again"
  else
    fail "round $round: the gateway did not become healthy (state '$(vpn_status state)')"
    stack_logs
  fi
  # What qBittorrent's image logs after its wait is over. Only from its new
  # start: the old one logs its shutdown, when the daemon stops it.
  qbt_log="$(docker logs -t --since "$(started "$qbittorrent")" "$qbittorrent" 2>&1 | grep -v "waiting for piavpn" || true)"
  qbt_first="${qbt_log%% *}"
  if [[ -z "$qbt_first" ]]; then
    fail "round $round: qBittorrent did not start"
  elif (($(ms "$closed" "$qbt_first") > 0)); then
    pass "round $round: qBittorrent started after the network was closed ($(ms "$closed" "$qbt_first") ms)"
  else
    fail "round $round: qBittorrent started before the network was closed ($(ms "$closed" "$qbt_first") ms)"
  fi
done

if ((exercised > 0)); then
  pass "$exercised of $ROUNDS rounds tested the race between the first send and the kill switch"
else
  fail "no round tested the race: every first send came after the tunnel was up"
fi
if ((${#margins[@]} > 0)); then
  echo "first send after the routing was in, ms: ${margins[*]} (smallest $(printf '%s\n' "${margins[@]}" | sort -n | awk 'NR == 1'))"
fi
finish "reboot test"
