#!/usr/bin/env bash
# Checks every container in the vpn container's network namespace, the way
# README ("Other containers in the vpn container's network") asks them to be
# set up:
#   - no capability beyond the ones Docker gives by default, and of those not
#     NET_RAW. So a member cannot change the network (NET_ADMIN), forge what
#     the firewall trusts (NET_RAW), or reach into other processes
#     (SYS_PTRACE, SYS_ADMIN), and neither can it with a capability nobody
#     thought of here;
#   - no-new-privileges, and not privileged;
#   - a process namespace of its own, as the vpn container has: a program that
#     sees piavpn's processes can signal them, and with SYS_PTRACE control them.
#
# A container is in the namespace if its network mode is "container:" the
# vpn container, or "container:" a container that is (a chain, such as a
# container joined to qBittorrent). Docker offers no other way in.
#
# The vpn container publishes the ports of them all, so it is checked too: over
# IPv6, Docker hides who connects, and WEBUI_ALLOWED_CIDRS lets everyone in.
#
# It reads what each container could ever do, not what its first process
# happens to hold: the bounding set (CapBnd) limits every process the
# container runs, "docker exec" included. It reads /proc on the host, so the
# containers need no tools of their own, and it needs no root.
#
# Usage, next to your compose.yaml (finds the vpn service's container):
#   scripts/check-members.sh
# or with the vpn container's name or ID:
#   scripts/check-members.sh arch-piavpn-vpn-1
set -euo pipefail

# What a member may hold: Docker's default capabilities without NET_RAW, as a
# mask over CAPABILITIES (linux/capability.h, in bit order).
ALLOWED_CAPS=$((16#a80405fb))
CAPABILITIES=(CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP
  LINUX_IMMUTABLE NET_BIND_SERVICE NET_BROADCAST NET_ADMIN NET_RAW IPC_LOCK IPC_OWNER
  SYS_MODULE SYS_RAWIO SYS_CHROOT SYS_PTRACE SYS_PACCT SYS_ADMIN SYS_BOOT SYS_NICE
  SYS_RESOURCE SYS_TIME SYS_TTY_CONFIG MKNOD LEASE AUDIT_WRITE AUDIT_CONTROL SETFCAP
  MAC_OVERRIDE MAC_ADMIN SYSLOG WAKE_ALARM BLOCK_SUSPEND AUDIT_READ PERFMON BPF
  CHECKPOINT_RESTORE)

# netns_owner CONTAINER: the container whose network namespace CONTAINER
# uses, following "container:" network modes to the end.
netns_owner() {
  local c="$1" mode hops=0
  while mode="$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$c")" && [[ "$mode" == container:* ]]; do
    c="${mode#container:}"
    hops=$((hops + 1))
    ((hops < 16)) || { echo "network modes of $1 loop" >&2; return 1; }
  done
  docker inspect --format '{{.Id}}' "$c"
}

# members_of VPN: the running containers in VPN's network namespace, VPN
# itself excluded, one ID per line.
members_of() {
  local vpn c
  vpn="$(docker inspect --format '{{.Id}}' "$1")"
  for c in $(docker ps -q --no-trunc); do
    [[ "$c" != "$vpn" ]] || continue
    [[ "$(netns_owner "$c")" == "$vpn" ]] && echo "$c"
  done
  return 0
}

# pid_problem CONTAINER: whether it shares its process namespace, or nothing.
pid_problem() {
  local mode
  mode="$(docker inspect --format '{{.HostConfig.PidMode}}' "$1")"
  case "$mode" in
    "" | private) ;;
    host) echo -n "uses the host's process namespace; " ;;
    *) echo -n "shares another container's process namespace; " ;;
  esac
}

# port_problem CONTAINER: the ports it publishes over IPv6, or nothing. A port
# published without a host address is on every IPv4 and every IPv6 address.
port_problem() {
  # The Go template's $port and $hosts are not shell variables.
  # shellcheck disable=SC2016
  echo -n "$(docker inspect --format '{{range $port, $hosts := .NetworkSettings.Ports}}{{range $hosts}}{{if gt (len (split .HostIp ":")) 1}}publishes {{$port}} over IPv6; {{end}}{{end}}{{end}}' "$1")"
}

# member_problems CONTAINER: what is wrong with a container in the vpn
# network, or nothing.
member_problems() {
  local pid status bnd extra bit
  pid="$(docker inspect --format '{{.State.Pid}}' "$1")"
  status="$(cat "/proc/$pid/status")"
  bnd="$(awk '$1 == "CapBnd:" { print $2 }' <<<"$status")"
  extra=$((16#$bnd & ~ALLOWED_CAPS))
  for ((bit = 0; bit < 63; bit++)); do
    if (((extra >> bit) & 1)); then echo -n "has ${CAPABILITIES[bit]:-capability $bit}; "; fi
  done
  if [[ "$(awk '$1 == "NoNewPrivs:" { print $2 }' <<<"$status")" != 1 ]]; then echo -n "no-new-privileges is off; "; fi
  if [[ "$(docker inspect --format '{{.HostConfig.Privileged}}' "$1")" != false ]]; then echo -n "privileged; "; fi
  pid_problem "$1"
  return 0
}

main() {
  local vpn="${1:-}" c problems members=0 failed=0
  local fix="Fix: give each one cap_drop: [NET_RAW] (or [ALL]) and security_opt: [no-new-privileges:true]"
  if [[ -z "$vpn" ]]; then
    vpn="$(docker compose ps -q vpn 2>/dev/null || true)"
    [[ -n "$vpn" ]] || { echo "no running vpn service here; run this next to your compose.yaml, or name the vpn container" >&2; exit 2; }
  fi
  [[ "$(docker inspect --format '{{.State.Running}}' "$vpn" 2>/dev/null)" == true ]] ||
    { echo "$vpn is not a running container" >&2; exit 2; }
  # The vpn container is not a member (piavpn needs NET_ADMIN), but sharing
  # its process namespace opens it the same way, from its own side.
  problems="$(pid_problem "$vpn")$(port_problem "$vpn")"
  if [[ -n "$problems" ]]; then
    echo "FAIL  the vpn container: ${problems%; }" >&2
    failed=1
  fi
  for c in $(members_of "$vpn"); do
    members=$((members + 1))
    problems="$(member_problems "$c")"
    if [[ -z "$problems" ]]; then
      echo "ok    $(docker inspect --format '{{.Name}}' "$c" | tr -d /)"
    else
      echo "FAIL  $(docker inspect --format '{{.Name}}' "$c" | tr -d /): ${problems%; }" >&2
      failed=1
    fi
  done
  echo "$members container(s) checked in the network of $(docker inspect --format '{{.Name}}' "$vpn" | tr -d /)"
  if ((failed)); then
    echo "$fix; no privileged, no pid:, and no cap_add that this check names; publish ports on an IPv4 address (README)." >&2
  fi
  return "$failed"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
