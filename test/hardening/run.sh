#!/usr/bin/env bash
# Hardening check: starts the real compose stack with test credentials and
# asserts the security properties of the *running* containers, so a change to
# compose.yaml or the image that weakens isolation fails CI.
#
# Usage: test/hardening/run.sh [IMAGE]   (default arch-piavpn:test; needs docker and sudo)
set -euo pipefail

IMAGE="${1:-arch-piavpn:test}"
# shellcheck source=../lib/stack.sh
. "$(dirname "$0")/../lib/stack.sh"

stack_init "$IMAGE" piavpn-hardening
trap stack_exit EXIT

echo "==> starting the stack"
if ! stack_up -d --wait --wait-timeout 300; then
  stack_logs
  exit 1
fi

vpn="$(compose ps -q vpn)"
qbt="$(compose ps -q qbittorrent)"
inspect() { docker inspect --format "$2" "$1"; }
# status_field CONTAINER FIELD: a field of /proc/self/status as seen by a process in the container.
status_field() { docker exec "$1" awk -v f="$2:" '$1 == f { print $2 }' /proc/self/status; }

echo "==> the release check refuses a test build"
# IMAGE is one, which scripts/check-release-image.sh must refuse for each of
# its reasons, and also when it cannot look (here: a go that fails).
release_check() { "$STACK_ROOT/scripts/check-release-image.sh" "$IMAGE" 2>&1 | grep '^FAIL' | cut -c7- | paste -sd ';' || true; }
expect "the release check refuses a test build" "$(release_check)" \
  "piavpn was built with the fakepia tag;piavpn reports a test version;the image contains the fake PIA server"
printf '#!/bin/sh\nexit 1\n' >"$STACK_WORK/go"
chmod +x "$STACK_WORK/go"
expect "the release check refuses an image it cannot read" "$(PATH="$STACK_WORK:$PATH" release_check)" \
  "cannot read piavpn's build tags;piavpn reports a test version;the image contains the fake PIA server"

echo "==> vpn container"
expect "vpn: effective capabilities are exactly NET_ADMIN" "$(status_field "$vpn" CapEff)" "0000000000001000"
expect "vpn: bounding set is exactly NET_ADMIN" "$(status_field "$vpn" CapBnd)" "0000000000001000"
expect "vpn: no-new-privileges is on" "$(status_field "$vpn" NoNewPrivs)" "1"
expect "vpn: seccomp filter is active" "$(status_field "$vpn" Seccomp)" "2"
expect "vpn: not privileged" "$(inspect "$vpn" '{{.HostConfig.Privileged}}')" "false"
expect "vpn: root filesystem is read-only" "$(inspect "$vpn" '{{.HostConfig.ReadonlyRootfs}}')" "true"
if docker exec "$vpn" touch /usr/local/bin/piavpn 2>/dev/null; then fail "vpn: binary is writable"; else pass "vpn: binary is not writable"; fi
expect "vpn: healthy" "$(inspect "$vpn" '{{.State.Health.Status}}')" "healthy"
expect "vpn: IPv6 disabled" "$(docker exec "$vpn" cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" "1"
# On a user-defined network resolv.conf always names Docker's embedded
# resolver (127.0.0.11); what matters is that its only upstream is piavpn's
# forwarder, not the host's resolvers (which would bypass the tunnel).
expect "vpn: dns setting is only the local forwarder" "$(inspect "$vpn" '{{json .HostConfig.Dns}}')" '["127.0.0.1"]'
expect "vpn: Docker's resolver forwards only to the local forwarder" \
  "$(docker exec "$vpn" sed -n 's/^# ExtServers: //p' /etc/resolv.conf)" "[127.0.0.1]"
if grep -qiE 'PASSWORD=|USERNAME=' <<<"$(docker inspect --format '{{json .Config.Env}}' "$vpn")"; then
  fail "vpn: a credential is in the environment"
else
  pass "vpn: no credentials in the environment"
fi
# The Go template's $p and $b are not shell variables.
# shellcheck disable=SC2016
expect "vpn: WebUI published only on the configured address" \
  "$(inspect "$vpn" '{{range $p, $b := .HostConfig.PortBindings}}{{$p}}={{range $b}}{{.HostIp}}:{{.HostPort}}{{end}} {{end}}')" "18080/tcp=127.0.0.1:18080 "

# The live container's cgroup files, which the unit tests only imitate.
cpu_check() { docker run --rm "$@" "$IMAGE" piavpn check 2>&1 | grep -c "of a CPU" || true; }
expect "vpn: the setup check warns about a CPU limit below 1" "$(cpu_check --cpus 0.5)" 1
expect "vpn: and not without one" "$(cpu_check)" 0

echo "==> qbittorrent container"
qbt_caps="$(status_field "$qbt" CapEff)"
# Bit 12 is NET_ADMIN, bit 13 NET_RAW.
if (( (16#$qbt_caps >> 12) & 1 )); then fail "qbittorrent: has NET_ADMIN"; else pass "qbittorrent: no NET_ADMIN"; fi
if (( (16#$qbt_caps >> 13) & 1 )); then fail "qbittorrent: has NET_RAW"; else pass "qbittorrent: no NET_RAW"; fi
expect "qbittorrent: not privileged" "$(inspect "$qbt" '{{.HostConfig.Privileged}}')" "false"
expect "qbittorrent: shares the vpn network namespace" "$(inspect "$qbt" '{{.HostConfig.NetworkMode}}')" "container:$vpn"
expect "qbittorrent: publishes no ports of its own" "$(inspect "$qbt" '{{len .HostConfig.PortBindings}}')" "0"
expect "qbittorrent: no-new-privileges is on" "$(status_field "$qbt" NoNewPrivs)" "1"

# Docker gives every container NET_RAW unless it is dropped, and with it a
# container in the vpn container's network can send raw frames that no rule
# in the namespace sees (README, "Other containers in the vpn container's
# network"). So every container there is checked, not only qBittorrent, with
# the same script users run on their own stack.
# shellcheck source=../../scripts/check-members.sh
. "$(dirname "$0")/../../scripts/check-members.sh"
members=0 bad=""
for c in $(members_of "$vpn"); do
  members=$((members + 1))
  problems="$(member_problems "$c")"
  [[ -z "$problems" ]] || bad+="$(inspect "$c" '{{.Name}}'): $problems"
done
if (( members > 0 )) && [[ -z "$bad" ]]; then
  pass "every container in the vpn network: no NET_RAW, no NET_ADMIN, no-new-privileges ($members checked; no other added capability, no shared process namespace)"
else
  fail "every container in the vpn network: no NET_RAW, no NET_ADMIN, no-new-privileges ($members checked; ${bad:-none found})"
fi
# The check itself: a container added with Docker's defaults must fail it,
# and one joined through another member (qBittorrent) must be found.
added="$(docker run -d --rm --network "container:$vpn" --entrypoint sleep "$IMAGE" 120)"
chained="$(docker run -d --rm --network "container:$qbt" --entrypoint sleep "$IMAGE" 120)"
problems="$(member_problems "$added")"
found="$(members_of "$vpn")"
docker rm -f -v "$added" "$chained" >/dev/null # -v: the image declares VOLUME /state
expect "the member check catches a container with Docker's defaults" "$problems" "has NET_RAW; no-new-privileges is off; "
if grep -qx "$chained" <<<"$found"; then
  pass "the member check finds a container joined through another member"
else
  fail "the member check finds a container joined through another member (found: ${found//$'\n'/ })"
fi

# A member set up as the README asks, except for one thing: the script a user
# runs must name it.
bad_member() { # bad_member CHECK WANTED DOCKER-RUN-OPTIONS...
  local check="$1" want="$2" id out status=0
  shift 2
  id="$(docker run -d --rm --network "container:$vpn" --cap-drop NET_RAW --security-opt no-new-privileges:true "$@" \
    --entrypoint sleep "$IMAGE" 120)"
  out="$("$STACK_ROOT/scripts/check-members.sh" "$vpn" 2>&1)" || status=$?
  docker rm -f -v "$id" >/dev/null
  if ((status == 1)) && grep -qE "^FAIL .*: $want\$" <<<"$out"; then
    pass "$check"
  else
    fail "$check (exit $status): $out"
  fi
}
bad_member "the member check catches a container with SYS_PTRACE" "has SYS_PTRACE" --cap-add SYS_PTRACE
bad_member "the member check catches a container with SYS_ADMIN" "has SYS_ADMIN" --cap-add SYS_ADMIN
# One that no rule names: the check allows a list, it does not forbid one.
bad_member "the member check catches a container with any other added capability" "has BPF" --cap-add BPF
bad_member "the member check catches a container in piavpn's process namespace" \
  "shares another container's process namespace" --pid "container:$vpn"
bad_member "the member check catches a container in the host's process namespace" \
  "uses the host's process namespace" --pid host
# Any container will do for the vpn container here; [::1] keeps the port local.
published="$(docker run -d --rm -p '[::1]::9' --entrypoint sleep "$IMAGE" 120)"
out="$("$STACK_ROOT/scripts/check-members.sh" "$published" 2>&1 || true)"
docker rm -f -v "$published" >/dev/null
expect "the member check catches a port published over IPv6" \
  "$(grep -F "the vpn container:" <<<"$out")" "FAIL  the vpn container: publishes 9/tcp over IPv6"
status=0
out="$("$STACK_ROOT/scripts/check-members.sh" "$vpn" 2>&1)" || status=$?
expect "the member check passes the stack as shipped" "$status" 0

finish hardening
