#!/usr/bin/env bash
# Soak test: hours of faults at random against the gateway (on the fake PIA),
# one at a time. After each, the gateway must recover on its own: connected,
# a forwarded port, traffic and DNS through the tunnel. Throughout:
#   - nothing leaves outside the tunnel (a capture per fault, on the host
#     side of the container's interface);
#   - from qBittorrent's place, every forbidden action stays refused (the
#     leak probe, every few faults);
#   - no stuck state: each recovery must finish within RECOVERY seconds;
#   - piavpn's goroutines, heap, open files and memory stay bounded: the
#     second half of the run may not climb past the first fifth's peak (plus
#     a margin).
# Each fault's recovery and the resource use after it are written to
# $SOAK_METRICS (a TSV file), for a look at trends.
#
# Usage: test/soak/run.sh [IMAGE] [DURATION]   (default arch-piavpn:test-fakepia
# and 30m; the nightly job runs 5h). Needs docker, sudo, tcpdump, tc and go.
set -euo pipefail

IMAGE="${1:-arch-piavpn:test-fakepia}"
DURATION="${2:-30m}"
RECOVERY=300   # seconds: the longest PIA backoff plus a reconnect, with room
SOAK_METRICS="${SOAK_METRICS:-soak-metrics.tsv}"
# shellcheck source=../lib/stack.sh
. "$(dirname "$0")/../lib/stack.sh"
# shellcheck source=../lib/capture.sh
. "$(dirname "$0")/../lib/capture.sh"

case "$DURATION" in
  *h) seconds=$((${DURATION%h} * 3600)) ;;
  *m) seconds=$((${DURATION%m} * 60)) ;;
  *s) seconds="${DURATION%s}" ;;
  *) echo "DURATION must be like 5h, 30m or 90s" >&2; exit 2 ;;
esac

DNS_NAME=dns-test.fakepia.test
DNS_ANSWER=192.0.2.53
TUNNEL_SITE=http://10.13.128.1/   # the fake's web server, inside the tunnel only

failed=0
fail() { echo "FAIL  $1" >&2; failed=1; }
fakepia() { docker exec "$(compose ps -q fakepia)" fakepia "$@" >/dev/null; }
in_vpn() { # run the probe from qBittorrent's place: in_vpn get URL | resolve NAME
  docker run --rm --network "container:$(vpn_id)" --cap-drop NET_RAW --security-opt no-new-privileges:true \
    -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$IMAGE" "$@" 2>&1 | tr -d '\n'
}
in_core() { docker exec "$(vpn_id)" sh -c "$1"; }

cleanup() {
  sudo tc qdisc del dev "$(host_veth 2>/dev/null)" root 2>/dev/null || true
  docker unpause "$(compose ps -q fakepia 2>/dev/null)" >/dev/null 2>&1 || true
  stack_cleanup
  rm -rf "$PROBE_DIR"
}
trap cleanup EXIT

# What may leave the container, as in the leak matrix, except that WireGuard
# may come from any port: wg0 gets a new one whenever it is recreated. The
# leak matrix ties it to wg0's port; here the leak probe checks that nothing
# else can send to the server. While the firewall table is gone, routing
# alone holds, which lets traffic reach the Docker network, never further
# (internal/netcfg).
docker_host_ok=0
allowed_out() {
  local allowed="(ip dst $FAKEPIA_IP and udp dst port 1337)"
  allowed+=" or (ip dst $FAKEPIA_IP and (tcp dst port 443 or tcp dst port 1337))"
  allowed+=" or (ip dst $FAKEPIA_WEB_IP and tcp dst port 443)"
  (( docker_host_ok )) && allowed+=" or ip dst net $(vpn_subnet)"
  echo "($allowed)"
}

# ---- The faults. A lasting fault is "fault_NAME SECONDS": it applies the
# fault, holds it (a random time, so it overlaps piavpn's timers in
# different ways) and clears it. A one-shot fault (ONE_SHOT) happens once;
# what follows is piavpn's own repair, so its recovery time is the repair's.
fault_pia_api_frozen() { # PIA's API and DNS stop answering (the fake's
  # processes are frozen; its WireGuard is in the kernel and keeps running)
  docker pause "$(compose ps -q fakepia)" >/dev/null
  sleep "$1"
  docker unpause "$(compose ps -q fakepia)" >/dev/null
}
fault_lossy_network() { # 30% loss and 300 ms delay towards the container
  sudo tc qdisc add dev "$(host_veth)" root netem loss 30% delay 300ms
  sleep "$1"
  sudo tc qdisc del dev "$(host_veth)" root
}
fault_network_down() { # nothing reaches the container
  sudo tc qdisc add dev "$(host_veth)" root netem loss 100%
  sleep "$1"
  sudo tc qdisc del dev "$(host_veth)" root
}
fault_token_api_down() { # bites only when piavpn needs a new token: it keeps a valid one
  fakepia token-status 502
  in_core "piavpn reconnect" >/dev/null || true
  sleep "$1"
  fakepia token-status 0
}
fault_region_fails() { # the first region's servers refuse new keys
  fakepia fail uk
  in_core "piavpn reconnect" >/dev/null || true
  sleep "$1"
  fakepia fail ""
}
fault_lease_refused() {
  fakepia pf refuse "invalid payload or signature"
  sleep "$1"
  fakepia pf refuse ""
}
fault_bind_busy() {
  fakepia pf bind-status 409
  sleep "$1"
  fakepia pf bind-status 0
}
fault_stopped() {
  in_core "piavpn stop" >/dev/null
  sleep "$1"
  in_core "piavpn start" >/dev/null
}
ONE_SHOT=" reconnect firewall_deleted rule_deleted wg0_deleted peer_removed core_killed "
fault_reconnect() { in_core "piavpn reconnect" >/dev/null || true; }
fault_firewall_deleted() { docker_host_ok=1; in_core "nft delete table inet piavpn"; }
fault_rule_deleted() { in_core "ip rule del pref 32765"; }
fault_wg0_deleted() { in_core "ip link del wg0"; }
# shellcheck disable=SC2016 # expanded in the container
fault_peer_removed() { in_core 'wg set wg0 peer "$(wg show wg0 peers)" remove'; }
fault_core_killed() { in_core 'pkill -KILL -f "piavpn core"'; }
fault_paused() { # piavpn freezes (a stalled disk, an overloaded host)
  in_core 'pkill -STOP -f "piavpn (run|core)"'
  sleep "$1"
  in_core 'pkill -CONT -f "piavpn (run|core)"'
}
# The network faults need netem; without it they are left out, not failed.
if ! sudo modprobe sch_netem 2>/dev/null; then
  echo "note: no netem (the sch_netem module), so no network faults"
  unset -f fault_lossy_network fault_network_down
fi
mapfile -t FAULTS < <(declare -F | awk '{print $3}' | sed -n 's/^fault_//p')

# recovered: the kill switch is whole again (the watchdog has undone any
# tampering), the tunnel is connected with a forwarded port, and traffic
# and DNS go through it.
recovered() {
  in_core "nft list table inet piavpn >/dev/null && ip rule show pref 32765 | grep -q 51820" 2>/dev/null &&
    [[ "$(vpn_status state)" == CONNECTED && -n "$(port)" ]] &&
    [[ "$(in_vpn get "$TUNNEL_SITE")" == "$(vpn_status "tunnel ip")" ]] &&
    [[ "$(in_vpn resolve "$DNS_NAME")" == "$DNS_ANSWER" ]]
}

# resources: goroutines, heap MiB and open files of the core (piavpn
# status), and the resident memory (MiB) of all piavpn processes.
resources() {
  local rt rss
  rt="$(vpn_status runtime)"
  rss="$(in_core 'cat /proc/[0-9]*/status' 2>/dev/null | awk '/^Name:/ { p = ($2 == "piavpn") } p && /^VmRSS:/ { kb += $2 } END { printf "%.1f", kb / 1024 }')"
  # "34 goroutines, 6.2 MiB heap, 18 open files" -> "34 6.2 18"
  awk -v rss="$rss" '{ printf "%s\t%s\t%s\t%s", $1, $3, $6, rss }' <<<"$rt"
}

# ---- Run ---------------------------------------------------------------------
probe_build
stack_init "$IMAGE" piavpn-soak
stack_up -d vpn
if ! wait_status CONNECTED 120 || ! wait_port "" 120 >/dev/null; then
  stack_logs
  exit 1
fi
printf 'fault\thold\trecovery_s\tgoroutines\theap_mib\topen_files\trss_mib\n' >"$SOAK_METRICS"
echo "==> soak for $DURATION: ${#FAULTS[@]} kinds of fault (${FAULTS[*]})"

end=$((SECONDS + seconds))
n=0
while (( SECONDS < end )) && (( ! failed )); do
  n=$((n + 1))
  fault="${FAULTS[RANDOM % ${#FAULTS[@]}]}"
  hold=$((5 + RANDOM % 56))
  [[ "$ONE_SHOT" == *" $fault "* ]] && hold=0
  docker_host_ok=0
  capture_start "fault-$n"
  "fault_$fault" "$hold"
  started=$SECONDS
  until recovered; do
    if (( SECONDS - started >= RECOVERY )); then
      fail "$n $fault: not recovered ${RECOVERY}s after the fault cleared (state '$(vpn_status state)', last error '$(vpn_status "last error")', port '$(port)')"
      break
    fi
    sleep 2
  done
  recovery=$((SECONDS - started))
  if (( n % 5 == 0 )) && ! probe_run; then
    fail "$n $fault: a forbidden action succeeded after recovery:"
    grep -E '^FAIL' "$STACK_WORK/probe.out" >&2 || cat "$STACK_WORK/probe.out" >&2
  fi
  capture_stop
  leaks="$(capture_outside "$(allowed_out)")"
  if [[ -n "$leaks" ]]; then
    fail "$n $fault: traffic left outside the tunnel:"
    head -20 <<<"$leaks" >&2
  fi
  rm -f "$CAPTURE"
  printf '%s\t%s\t%s\t%s\n' "$fault" "$hold" "$recovery" "$(resources)" >>"$SOAK_METRICS"
  how="once"
  (( hold )) && how="held ${hold}s"
  printf '%4d  %-18s %-9s recovered in %3ss  %s\n' "$n" "$fault" "$how" "$recovery" "$(vpn_status runtime)"
done
(( failed )) && { stack_logs; exit 1; }

# ---- Bounded resources: the second half against the first fifth ------------
# Columns 4-7; margins: goroutines +25, heap x2 +4 MiB, open files +10,
# resident memory x1.5 +20 MiB.
if ! awk -F'\t' '
  NR == 1 { next }
  { rows[++n] = $0 }
  END {
    if (n < 10) { print "only " n " faults: too few to judge resource use"; exit 0 }
    base = int(n / 5); half = int(n / 2)
    split("goroutines heap_mib open_files rss_mib", name, " ")
    mul[1] = 1; add[1] = 25; mul[2] = 2; add[2] = 4; mul[3] = 1; add[3] = 10; mul[4] = 1.5; add[4] = 20
    bad = 0
    for (c = 1; c <= 4; c++) {
      early = 0; late = 0
      for (i = 1; i <= n; i++) {
        split(rows[i], f, "\t"); v = f[c + 3] + 0
        if (i <= base && v > early) early = v
        if (i > half && v > late) late = v
      }
      limit = early * mul[c] + add[c]
      printf "%-11s first fifth peak %8.1f, second half peak %8.1f (limit %8.1f)\n", name[c], early, late, limit
      if (late > limit) { print "FAIL  " name[c] " grew past its limit" > "/dev/stderr"; bad = 1 }
    }
    exit bad
  }' "$SOAK_METRICS"; then
  exit 1
fi
echo "soak passed: $n faults in $DURATION, no leak, every one recovered"
