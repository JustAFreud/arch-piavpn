#!/usr/bin/env bash
# Checks every container in the vpn container's network namespace, the way
# README ("Other containers in the vpn container's network") asks them to be
# set up: no NET_RAW, no NET_ADMIN, no-new-privileges, not privileged.
#
# A container is in the namespace if its network mode is "container:" the
# vpn container, or "container:" a container that is (a chain, such as a
# container joined to qBittorrent). Docker offers no other way in.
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

# member_problems CONTAINER: what is wrong with a container in the vpn
# network, or nothing.
member_problems() {
  local pid status bnd
  pid="$(docker inspect --format '{{.State.Pid}}' "$1")"
  status="$(cat "/proc/$pid/status")"
  bnd="$(awk '$1 == "CapBnd:" { print $2 }' <<<"$status")"
  if (( (16#$bnd >> 12) & 1 )); then echo -n "has NET_ADMIN; "; fi
  if (( (16#$bnd >> 13) & 1 )); then echo -n "has NET_RAW; "; fi
  if [[ "$(awk '$1 == "NoNewPrivs:" { print $2 }' <<<"$status")" != 1 ]]; then echo -n "no-new-privileges is off; "; fi
  if [[ "$(docker inspect --format '{{.HostConfig.Privileged}}' "$1")" != false ]]; then echo -n "privileged; "; fi
  return 0
}

main() {
  local vpn="${1:-}" c problems members=0 failed=0
  if [[ -z "$vpn" ]]; then
    vpn="$(docker compose ps -q vpn 2>/dev/null || true)"
    [[ -n "$vpn" ]] || { echo "no running vpn service here; run this next to your compose.yaml, or name the vpn container" >&2; exit 2; }
  fi
  [[ "$(docker inspect --format '{{.State.Running}}' "$vpn" 2>/dev/null)" == true ]] ||
    { echo "$vpn is not a running container" >&2; exit 2; }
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
    echo "Fix: give each one cap_drop: [NET_RAW] (or [ALL]) and security_opt: [no-new-privileges:true] (README)." >&2
  fi
  return "$failed"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
