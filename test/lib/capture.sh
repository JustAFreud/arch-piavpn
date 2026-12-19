# Helpers for tests that watch what leaves the vpn container: the leak
# matrix and the soak test. Source after stack.sh, and call probe_build
# before probe_run. Needs sudo, tcpdump and go.
#
#   vpn_ip, vpn_subnet, vpn_mac           the vpn container's eth0
#   wg_port                               wg0's UDP port (0 without wg0)
#   host_veth                             the host end of the vpn container's eth0
#   capture_start NAME / capture_stop     record what crosses eth0 into $CAPTURE
#   capture_outside ALLOWED               print captured packets the container sent
#                                         that ALLOWED (a tcpdump filter) does not match
#   capture_count                         packets captured in total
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

capture_start() {
  CAPTURE="$STACK_WORK/$1.pcap"
  sudo tcpdump -i "$(host_veth)" -n -U -s 128 -w "$CAPTURE" 'ip or ip6' >/dev/null 2>&1 &
  CAPTURE_PID=$!
  sleep 2   # let tcpdump attach first
}

capture_stop() {
  sleep 1
  sudo kill -INT "$CAPTURE_PID" 2>/dev/null || true
  wait "$CAPTURE_PID" 2>/dev/null || true
}

# Only frames from the container's MAC count: the host's end of the veth
# sends its own IPv6 housekeeping, which is not the container's doing.
# Anything that would make the check pass without checking is reported as a
# finding, since an empty answer reads as "nothing left": a capture that
# cannot be read (tcpdump never started, or wrote nothing), an unknown
# address or MAC, or a filter tcpdump rejects (an empty field in ALLOWED,
# such as the subnet, makes it invalid).
capture_outside() {
  local ip mac filter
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
  filter="ether src $mac and not (ip src $ip and $1)"
  if ! sudo tcpdump -d -r "$CAPTURE" "$filter" >/dev/null 2>&1; then
    echo "tcpdump rejects the filter, so nothing was checked (is a field empty?): $filter"
    return
  fi
  if ! sudo tcpdump -n -r "$CAPTURE" "$filter" 2>/dev/null; then
    echo "reading $CAPTURE with the filter failed, so nothing was checked"
  fi
}

capture_count() { sudo tcpdump -n -r "$CAPTURE" 2>/dev/null | wc -l; }

probe_run() {
  docker run --rm --network "container:$(vpn)" \
    --cap-drop NET_RAW --security-opt no-new-privileges:true \
    -e "PROBE_DOCKER_HOST_OK=${1:-0}" -e "PROBE_PIA_IP=$FAKEPIA_IP" \
    -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$STACK_IMAGE" >"$STACK_WORK/probe.out" 2>&1
}
