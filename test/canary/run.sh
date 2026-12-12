#!/usr/bin/env bash
# Live canary: the gateway against PIA's real servers, with a PIA account,
# set up as the README sets it up. It must connect, forward a port, pass
# its own health check, and, from qBittorrent's place, resolve names and
# reach the Internet (PIA's own website, so no outside service learns this
# host's address). The leak tests prove that the traffic goes through the tunnel.
#
# The nightly job runs it with a dedicated test account, when one is set up
# (docs/development.md, "Live PIA canary"). The credentials come from
# PIA_CANARY_USERNAME and PIA_CANARY_PASSWORD and go only into root-owned
# 0400 secret files, as "make secrets" writes them. Or CANARY_SECRETS_DIR
# names a directory of such files already made, used as it is.
#
# Usage: test/canary/run.sh IMAGE [REGIONS]   (default: three Canadian
# regions that forward ports). Needs docker and sudo.
set -euo pipefail

IMAGE="${1:?usage: test/canary/run.sh IMAGE [REGIONS]}"
REGIONS="${2:-ca_vancouver,ca_toronto,ca_montreal}"
secrets="${CANARY_SECRETS_DIR:-}"
[[ -n "$secrets" ]] || : "${PIA_CANARY_USERNAME:?not set}" "${PIA_CANARY_PASSWORD:?not set}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
project=piavpn-canary

compose() { docker compose -p "$project" -f "$root/compose.yaml" --env-file "$work/.env" "$@"; }
cleanup() {
  compose down -v --timeout 5 >/dev/null 2>&1 || true
  sudo rm -rf "$work"
}
trap cleanup EXIT

failures=0
pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1" >&2; failures=$((failures + 1)); }

mkdir -p "$work/qbittorrent" "$work/downloads"
if [[ -z "$secrets" ]]; then
  secrets="$work/secrets"
  mkdir -p "$secrets"
  chmod 0700 "$secrets"
  printf '%s\n' "$PIA_CANARY_USERNAME" | sudo tee "$secrets/pia_username" >/dev/null
  printf '%s\n' "$PIA_CANARY_PASSWORD" | sudo tee "$secrets/pia_password" >/dev/null
  sudo chown root:root "$secrets/pia_username" "$secrets/pia_password"
  sudo chmod 0400 "$secrets/pia_username" "$secrets/pia_password"
fi
cat >"$work/.env" <<EOF
VPN_IMAGE=$IMAGE
PIA_REGIONS=$REGIONS
WEBUI_BIND=127.0.0.1
SECRETS_DIR=$secrets
QBT_CONFIG_DIR=$work/qbittorrent
DOWNLOADS_DIR=$work/downloads
QBITTORRENT_WEBUI_PASSWORD=unused-the-canary-runs-only-vpn
EOF

vpn() { compose ps -q vpn; }
status() { docker exec "$(vpn)" piavpn status 2>/dev/null | sed -n "s/^$1: *//p"; }
# as_qbittorrent ARGS...: a command from qBittorrent's place in the namespace.
as_qbittorrent() {
  docker run --rm --network "container:$(vpn)" --cap-drop NET_RAW --security-opt no-new-privileges:true \
    --entrypoint "$1" "$IMAGE" "${@:2}"
}

echo "==> configuration"
if compose run --rm --no-deps vpn piavpn check; then pass "piavpn check"; else fail "piavpn check"; fi

echo "==> connect"
compose up -d vpn
deadline=$((SECONDS + 180))
until [[ "$(status state)" == CONNECTED && "$(status port)" =~ ^[0-9]+ ]] || (( SECONDS >= deadline )); do sleep 2; done
if [[ "$(status state)" == CONNECTED ]]; then
  pass "connected to $(status region) ($(status server))"
else
  fail "not connected within 180 s: state '$(status state)', last error '$(status "last error")'"
fi
if [[ "$(status port)" =~ ^[0-9]+ ]]; then pass "port forwarded"; else fail "no port: '$(status port)' '$(status "port error")'"; fi
if docker exec "$(vpn)" piavpn health >/dev/null 2>&1; then pass "health"; else fail "health: $(docker exec "$(vpn)" piavpn health 2>&1)"; fi

echo "==> from qBittorrent's place"
if as_qbittorrent getent hosts www.privateinternetaccess.com >/dev/null; then pass "a name resolves"; else fail "no name resolves"; fi
code="$(as_qbittorrent curl -sS -m 15 -o /dev/null -w '%{http_code}' https://www.privateinternetaccess.com/ || true)"
if [[ "$code" =~ ^[23][0-9][0-9]$ ]]; then pass "the Internet is reachable (HTTP $code)"; else fail "the Internet is not reachable (HTTP '$code')"; fi

if (( failures )); then
  compose logs --tail 80 vpn
  echo "$failures canary check(s) failed" >&2
  exit 1
fi
echo "canary passed"
