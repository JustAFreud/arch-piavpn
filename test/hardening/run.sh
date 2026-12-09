#!/usr/bin/env bash
# Hardening check: starts the real compose stack with test credentials and
# asserts the security properties of the *running* containers, so a change to
# compose.yaml or the image that weakens isolation fails CI.
#
# Usage: test/hardening/run.sh [IMAGE]   (default arch-piavpn:test; needs docker and sudo)
set -euo pipefail

IMAGE="${1:-arch-piavpn:test}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
PROJECT="piavpn-hardening"
failures=0

compose() {
  docker compose -p "$PROJECT" -f "$ROOT/compose.yaml" --env-file "$WORK/.env" "$@"
}

cleanup() {
  compose down -v --timeout 5 >/dev/null 2>&1 || true
  sudo rm -rf "$WORK"
}
trap cleanup EXIT

pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1" >&2; failures=$((failures + 1)); }
expect() { # expect DESCRIPTION ACTUAL WANTED
  if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1 (got '$2', want '$3')"; fi
}

# Test secrets, owned by root with mode 0400 exactly as 'make secrets' does.
mkdir -p "$WORK/secrets" "$WORK/qbittorrent" "$WORK/downloads"
printf 'p0000000\n' | sudo tee "$WORK/secrets/pia_username" >/dev/null
printf 'not-a-real-password\n' | sudo tee "$WORK/secrets/pia_password" >/dev/null
sudo chown root:root "$WORK/secrets/"*
sudo chmod 0400 "$WORK/secrets/"*

cat >"$WORK/.env" <<ENV
VPN_IMAGE=$IMAGE
PIA_REGIONS=uk
WEBUI_PORT=18080
WEBUI_BIND=127.0.0.1
VPN_SUBNET=172.29.250.0/24
SECRETS_DIR=$WORK/secrets
QBT_CONFIG_DIR=$WORK/qbittorrent
DOWNLOADS_DIR=$WORK/downloads
PUID=$(id -u)
PGID=$(id -g)
ENV

echo "==> starting the stack"
if ! compose up -d --wait --wait-timeout 300; then
  compose ps
  compose logs --tail 50
  exit 1
fi

vpn="$(compose ps -q vpn)"
qbt="$(compose ps -q qbittorrent)"
inspect() { docker inspect --format "$2" "$1"; }
# status_field CONTAINER FIELD: a field of /proc/self/status as seen by a process in the container.
status_field() { docker exec "$1" awk -v f="$2:" '$1 == f { print $2 }' /proc/self/status; }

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
if docker inspect --format '{{json .Config.Env}}' "$vpn" | grep -qiE 'PASSWORD=|USERNAME='; then
  fail "vpn: a credential is in the environment"
else
  pass "vpn: no credentials in the environment"
fi
# The Go template's $p and $b are not shell variables.
# shellcheck disable=SC2016
expect "vpn: WebUI published only on the configured address" \
  "$(inspect "$vpn" '{{range $p, $b := .HostConfig.PortBindings}}{{$p}}={{range $b}}{{.HostIp}}:{{.HostPort}}{{end}} {{end}}')" "18080/tcp=127.0.0.1:18080 "

echo "==> qbittorrent container"
qbt_caps="$(status_field "$qbt" CapEff)"
# Bit 12 is NET_ADMIN, bit 13 NET_RAW.
if (( (16#$qbt_caps >> 12) & 1 )); then fail "qbittorrent: has NET_ADMIN"; else pass "qbittorrent: no NET_ADMIN"; fi
if (( (16#$qbt_caps >> 13) & 1 )); then fail "qbittorrent: has NET_RAW"; else pass "qbittorrent: no NET_RAW"; fi
expect "qbittorrent: not privileged" "$(inspect "$qbt" '{{.HostConfig.Privileged}}')" "false"
expect "qbittorrent: shares the vpn network namespace" "$(inspect "$qbt" '{{.HostConfig.NetworkMode}}')" "container:$vpn"
expect "qbittorrent: publishes no ports of its own" "$(inspect "$qbt" '{{len .HostConfig.PortBindings}}')" "0"
expect "qbittorrent: no-new-privileges is on" "$(status_field "$qbt" NoNewPrivs)" "1"

if (( failures > 0 )); then
  echo "$failures hardening check(s) failed" >&2
  exit 1
fi
echo "all hardening checks passed"
