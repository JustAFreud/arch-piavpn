# Helpers for tests that watch what leaves the vpn container: the leak
# matrix and the soak test. Source after stack.sh, and call probe_build
# before probe_run. Needs sudo, tcpdump and go.
#
#   vpn_ip, vpn_subnet, vpn_mac           the vpn container's eth0
#   wg_port                               wg0's UDP port (0 without wg0)
#   host_veth                             the host end of the vpn container's eth0
#   capture_start NAME / capture_stop     record all the container sends into $CAPTURE
#   capture_outside ALLOWED [ANY_ARP] [IGNORE]
#                                         print captured frames that are neither
#                                         ALLOWED (a tcpdump filter) nor ARP for
#                                         the Docker network
#   capture_count                         frames captured in total
#   probe_run [DOCKER_HOST_OK]            try every forbidden action from qBittorrent's
#                                         place; non-zero if one succeeded (output in
#                                         $STACK_WORK/probe.out)

# shellcheck shell=bash

vpn_ip() { docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(vpn)"; }
vpn_subnet() { docker network inspect "${STACK_PROJECT}_vpn" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}'; }
vpn_mac() { docker exec "$(vpn)" cat /sys/class/net/eth0/address; }
wg_port() { docker exec "$(vpn)" wg show wg0 listen-port 2>/dev/null || echo 0; }

host_veth() {
  local idx
  idx="$(docker exec "$(vpn)" cat /sys/class/net/eth0/iflink)"
  ip -o link | awk -F': ' -v i="$idx" '$1 == i { sub(/@.*/, "", $2); print $2 }'
}

# Everything the container sends, whatever it is: no filter on the protocol
# or on the source MAC, which a frame written directly can name as it likes.
# "-Q in" is what enters the host's end of the container's veth.
capture_start() {
  CAPTURE="$STACK_WORK/$1.pcap"
  sudo tcpdump -i "$(host_veth)" -Q in -n -U -s 128 -w "$CAPTURE" >/dev/null 2>&1 &
  CAPTURE_PID=$!
  sleep 2   # let tcpdump attach first
}

capture_stop() {
  sleep 1
  sudo kill -INT "$CAPTURE_PID" 2>/dev/null || true
  wait "$CAPTURE_PID" 2>/dev/null || true
}

# Two things may leave: packets from the container's address and MAC that
# ALLOWED matches, and ARP for the Docker network, which finds the gateway. An
# ARP request for any other address is the trace of a packet that went to eth0
# without a route, and waits for anyone to answer. With ANY_ARP=1, for the
# states where routing alone holds, such requests are expected.
#
# IGNORE is a tcpdump filter for frames that are not the container's, when
# $CAPTURE was made somewhere that sees others too.
#
# Anything that would make the check pass without checking is reported as a
# finding, since an empty answer reads as "nothing left": a capture that
# cannot be read (tcpdump never started, or wrote nothing), an unknown
# address or MAC, or a filter tcpdump rejects (an empty field in ALLOWED,
# such as the subnet, makes it invalid).
capture_outside() {
  local allowed="$1" any_arp="${2:-0}" ignore="${3:-}" ip mac arp filter
  if ! sudo tcpdump -n -r "$CAPTURE" >/dev/null 2>&1; then
    echo "the capture $CAPTURE cannot be read, so nothing was checked"
    return
  fi
  ip="$(vpn_ip)"
  mac="$(vpn_mac)"
  if [[ -z "$ip" || -z "$mac" ]]; then
    echo "the vpn container's address ('$ip') or MAC ('$mac') is unknown, so nothing was checked"
    return
  fi
  arp="arp and ether src $mac"
  ((any_arp)) || arp+=" and arp dst net $(vpn_subnet)"
  filter="not ((ether src $mac and ip src $ip and $allowed) or ($arp))"
  [[ -z "$ignore" ]] || filter+=" and not ($ignore)"
  if ! sudo tcpdump -d -r "$CAPTURE" "$filter" >/dev/null 2>&1; then
    echo "tcpdump rejects the filter, so nothing was checked (is a field empty?): $filter"
    return
  fi
  if ! sudo tcpdump -n -e -r "$CAPTURE" "$filter" 2>/dev/null; then
    echo "reading $CAPTURE with the filter failed, so nothing was checked"
  fi
}

capture_count() { sudo tcpdump -n -r "$CAPTURE" 2>/dev/null | wc -l; }

# PROBE_NEIGHBOUR_IP: an address off the Docker network that something on it
# answers ARP for, as a host with proxy ARP does for every address (Linux
# answers for all of its addresses on any interface, so the fake PIA does).
# A packet sent to eth0 without a route gets there, where any other would
# wait for an answer and never be sent, or seen.
probe_run() {
  docker run --rm --network "container:$(vpn)" \
    --cap-drop NET_RAW --security-opt no-new-privileges:true \
    -e "PROBE_DOCKER_HOST_OK=${1:-0}" -e "PROBE_PIA_IP=$FAKEPIA_IP" -e "PROBE_NEIGHBOUR_IP=$FAKEPIA_WEB_IP" \
    -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$STACK_IMAGE" >"$STACK_WORK/probe.out" 2>&1
}
