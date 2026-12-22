#!/usr/bin/env bash
# End-to-end with the real qBittorrent image (the one pinned in
# compose.yaml), against the fake PIA. Its port script must read the
# forwarded port from piavpn's control API and set it in qBittorrent, bound
# to wg0, so peers reach it through the tunnel; follow the port when it
# changes; and be back on it after the vpn container is recreated or
# restarted. The WebUI password from .env must log in, also after a
# restart, and a qBittorrent folder from binhex/arch-qbittorrentvpn must work
# unchanged. Then the same with basic auth on the control API
# (compose.control-api-auth.yaml).
#
# Usage: test/e2e/qbittorrent.sh [IMAGE]   (default arch-piavpn:test-fakepia,
# a test build from "make test-image"; needs docker, sudo and go)
set -euo pipefail

IMAGE="${1:-arch-piavpn:test-fakepia}"
# shellcheck source=../lib/stack.sh
. "$(dirname "$0")/../lib/stack.sh"
trap stack_exit EXIT
probe_build

qbt() { compose ps -q qbittorrent; }

# up: start the stack (after stack_init), until both containers are up.
up() {
  if ! stack_up -d --wait --wait-timeout 300; then
    stack_logs
    exit 1
  fi
}

# pref NAME: one of qBittorrent's preferences, from its WebUI API inside its
# container. No login: the image turns on bypass_local_auth for loopback
# when it sets the port, so until then this prints nothing.
pref() {
  docker exec "$(qbt)" sh -c \
    'curl -s -m 5 "http://127.0.0.1:$1/api/v2/app/preferences" | jq -r --arg k "$2" ".[\$k]"' \
    _ "$WEBUI_PORT" "$1" 2>/dev/null || true
}

# webui_login PASSWORD: log in to the WebUI from the LAN side (the published
# port), as a browser does; true if qBittorrent accepts the password. Avoid
# wrong attempts: qBittorrent bans an address after five.
webui_login() {
  local answer
  answer="$(curl -s -m 5 -w ' %{http_code}' --data-urlencode username=admin --data-urlencode "password=$1" \
    -H "Referer: http://127.0.0.1:$WEBUI_PORT" "http://127.0.0.1:$WEBUI_PORT/api/v2/auth/login")"
  # 204 since qBittorrent 5.2; "Ok." with 200 before.
  [[ "$answer" == " 204" || "$answer" == "Ok. 200" ]]
}

# wait_listen_port PORT: wait until qBittorrent's listening port is PORT. The
# image checks the control API every 20 s.
wait_listen_port() {
  wait_for 180 listen_port_is "$1" && return
  echo "qBittorrent's listen_port is '$(pref listen_port)', not $1" >&2
  return 1
}
listen_port_is() { [[ "$(pref listen_port)" == "$1" ]]; }

# check_port NAME: qBittorrent listens on the forwarded port, on wg0 only,
# and peers reach it through the tunnel.
check_port() {
  local forwarded tunnel_ip listeners
  forwarded="$(port)"
  tunnel_ip="$(vpn_status "tunnel ip")"
  if wait_listen_port "$forwarded"; then
    pass "$1: qBittorrent's listening port is the forwarded port ($forwarded)"
  else
    fail "$1: qBittorrent did not take the forwarded port"
    compose logs --tail 40 qbittorrent
    return
  fi
  expect "$1: bound to the tunnel" "$(pref current_network_interface)" wg0
  expect "$1: UPnP off" "$(pref upnp)" false
  expect "$1: random port off" "$(pref random_port)" false
  # Its sockets for the port are bound to wg0 and the tunnel's address only.
  listeners="$(docker exec "$(vpn)" ss -Hltn "sport = :$forwarded" | awk '{print $4}' | sort -u | tr '\n' ' ')"
  expect "$1: it listens on wg0 only" "$listeners" "$tunnel_ip%wg0:$forwarded "
  # A TCP connection from the fake PIA's side, as a peer on the internet.
  if from_fakepia dial "$tunnel_ip:$forwarded" >/dev/null; then
    pass "$1: a peer reaches qBittorrent through the tunnel"
  else
    fail "$1: a peer cannot reach qBittorrent through the tunnel"
  fi
}

echo "==> qBittorrent's image takes the forwarded port"
stack_init "$IMAGE" piavpn-qbt
up
check_port "first port"

# A reconnect moves to another server, so the port changes.
old="$(port)"
tunnel_ip="$(vpn_status "tunnel ip")"
docker exec "$(vpn)" piavpn reconnect >/dev/null
if wait_new_tunnel "$tunnel_ip" 120 && wait_port "$old" 90 >/dev/null; then
  check_port "new port"
  if log_has vpn "control API: stop requested"; then
    fail "qBittorrent's image restarted the VPN, so it did not see a usable port in time"
  else
    pass "qBittorrent's image never restarted the VPN"
  fi
else
  fail "piavpn reconnect did not give a new port (from $old)"
fi

echo "==> qBittorrent waits for piavpn before it starts"
# As at a host reboot, where Docker starts it whether or not piavpn is ready:
# here piavpn's core is frozen, so its control API does not answer, and
# Docker restarts the container.
image_cmd="$(docker image inspect -f '{{join .Config.Cmd " "}}' "$(docker inspect -f '{{.Config.Image}}' "$(qbt)")")"
expect "the wait ends with the image's own command" \
  "$(docker inspect -f '{{index .Config.Cmd 2}}' "$(qbt)" | grep . | tail -1)" "exec $image_cmd"
docker exec "$(vpn)" pkill -STOP -f "piavpn core"
since="$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"
docker restart "$(qbt)" >/dev/null
restarted_at="$(docker inspect -f '{{.State.StartedAt}}' "$(qbt)")"
sleep 10
if [[ "$restarted_at" > "$since" ]]; then pass "Docker restarted it"; else fail "Docker did not restart it, so nothing was tested"; fi
expect "it only waits" "$(docker logs --since "$restarted_at" "$(qbt)" 2>&1)" "waiting for piavpn (the vpn service) to close the network"
docker exec "$(vpn)" pkill -CONT -f "piavpn core"
if wait_status CONNECTED 120 && wait_port "" 90 >/dev/null; then
  check_port "once piavpn answers"
else
  fail "the tunnel did not come back after the core was frozen"
  stack_logs
fi

echo "==> the WebUI password from .env"
# QBITTORRENT_WEBUI_PASSWORD is qBittorrent's password, and the image never
# logs it. Without it, the image would make up a new one at every start.
if webui_login "$STACK_QBT_PASSWORD"; then
  pass "the WebUI password from .env logs in"
else
  fail "the WebUI password from .env does not log in"
fi
if grep -qF "$STACK_QBT_PASSWORD" <<<"$(compose logs qbittorrent 2>&1)"; then
  fail "the WebUI password is in qBittorrent's log"
else
  pass "the WebUI password is not in qBittorrent's log"
fi
expect "no password file made up by the image" \
  "$(find "$STACK_WORK/qbittorrent" -name '.webui_auto_password*' | wc -l)" 0
# The image turns on bypass_local_auth (T27). That must open the WebUI only to
# the namespace's own loopback (the control: it answers there), never to the
# LAN, neither through the published port nor straight to eth0.
webui_api() { echo "http://$1:$WEBUI_PORT/api/v2/app/version"; }
vpn_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(vpn)")"
expect "without the password, the WebUI answers the namespace's loopback" \
  "$(docker exec "$(qbt)" curl -s -m 5 -o /dev/null -w '%{http_code}' "$(webui_api 127.0.0.1)" || true)" 200
expect "without the password, the WebUI refuses the LAN side (the published port)" \
  "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$(webui_api 127.0.0.1)" || true)" 403
expect "without the password, the WebUI refuses the LAN side (eth0)" \
  "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$(webui_api "$vpn_ip")" || true)" 403
# It is set on qBittorrent's service only: piavpn never has it.
if docker exec "$(vpn)" sh -c 'env' | grep -qF "$STACK_QBT_PASSWORD"; then
  fail "the WebUI password is in the vpn container's environment"
else
  pass "the WebUI password is not in the vpn container's environment"
fi

echo "==> qBittorrent follows a new or restarted vpn container"
# qBittorrent joins the vpn container's network namespace. A new vpn
# container, or a restarted one, has a new namespace: qBittorrent must be
# restarted into it, or it is left in the old one, with no way out.
same_namespace() {
  local a b
  a="$(docker inspect -f '{{.State.Pid}}' "$(vpn)")"
  b="$(docker inspect -f '{{.State.Pid}}' "$(qbt)")"
  [[ "$(sudo readlink "/proc/$a/ns/net")" == "$(sudo readlink "/proc/$b/ns/net")" ]]
}
# after_change NAME: qBittorrent is in the vpn container's namespace, and
# has the same forwarded port again (piavpn keeps it in /state).
after_change() {
  if ! wait_status CONNECTED 120 || ! wait_port "" 60 >/dev/null; then
    fail "$1: the tunnel did not come back"
    stack_logs
    return
  fi
  if same_namespace; then
    pass "$1: qBittorrent is in the vpn container's network namespace"
  else
    fail "$1: qBittorrent was left in the old network namespace"
  fi
  expect "$1: the same forwarded port" "$(port)" "$old"
  check_port "$1"
}
old="$(port)"

# A changed setting, applied as the README says: compose recreates the vpn
# container, and qBittorrent with it.
echo "LOG_LEVEL=debug" >>"$STACK_WORK/.env"
compose up -d --wait --wait-timeout 300 >/dev/null 2>&1
after_change "changed setting, up -d"

# compose restart vpn restarts qBittorrent too (depends_on: restart: true).
compose restart vpn >/dev/null 2>&1
after_change "compose restart vpn"

# After that restart (qBittorrent's too), the password still logs in, and a
# new port still reaches qBittorrent: its port script logs in to set it.
if webui_login "$STACK_QBT_PASSWORD"; then
  pass "compose restart vpn: the WebUI password still logs in"
else
  fail "compose restart vpn: the WebUI password no longer logs in"
fi
tunnel_ip="$(vpn_status "tunnel ip")"
docker exec "$(vpn)" piavpn reconnect >/dev/null
if wait_new_tunnel "$tunnel_ip" 120 && wait_port "$old" 90 >/dev/null; then
  check_port "a new port after the restart"
else
  fail "piavpn reconnect did not give a new port after the restart (from $old)"
fi
old="$(port)"

# Docker restarting the vpn container by itself (its restart policy) does
# not: qBittorrent keeps the old namespace, which has lost eth0. The
# documented fix (docs/troubleshooting.md) brings it back.
docker restart "$(vpn)" >/dev/null
wait_status CONNECTED 120 >/dev/null || true
expect "docker restart vpn: qBittorrent's old namespace has no eth0" \
  "$(docker exec "$(qbt)" sh -c 'ls /sys/class/net' 2>/dev/null | grep -cx eth0)" 0
compose up -d --force-recreate --wait --wait-timeout 300 qbittorrent >/dev/null 2>&1
after_change "docker restart vpn, then the fix"
stack_cleanup

echo "==> a qBittorrent folder from binhex/arch-qbittorrentvpn"
# testdata/qbittorrentvpn is the folder as that image left it (qBittorrent
# 5.3.1): a WebUI password and a category set in its WebUI, and the binding
# to tun0 of its OpenVPN mode. It is used unchanged, as the README's
# migration steps say, with QBITTORRENT_WEBUI_PASSWORD set to that password.
MIGRATED_PASSWORD=MigrateTest42
stack_init "$IMAGE" piavpn-qbt "QBITTORRENT_WEBUI_PASSWORD=$MIGRATED_PASSWORD"
cp -R "$STACK_ROOT/test/e2e/testdata/qbittorrentvpn/." "$STACK_WORK/qbittorrent/"
up
check_port "migrated"
if webui_login "$MIGRATED_PASSWORD"; then
  pass "migrated: the old WebUI password logs in"
else
  fail "migrated: the old WebUI password does not log in"
fi
expect "migrated: its category is kept" \
  "$(docker exec "$(qbt)" curl -s -m 5 "http://127.0.0.1:$WEBUI_PORT/api/v2/torrents/categories" | jq -r 'keys | join(",")')" tv
expect "migrated: no password file made up by the image" \
  "$(find "$STACK_WORK/qbittorrent" -name '.webui_auto_password*' | wc -l)" 0
old="$(port)"
tunnel_ip="$(vpn_status "tunnel ip")"
docker exec "$(vpn)" piavpn reconnect >/dev/null
if wait_new_tunnel "$tunnel_ip" 120 && wait_port "$old" 90 >/dev/null; then
  check_port "migrated, new port"
else
  fail "migrated: piavpn reconnect did not give a new port (from $old)"
fi
stack_cleanup

echo "==> with basic auth on the control API"
# Random letters and digits, as the control API requires.
password="$(head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"
STACK_OVERRIDES=(compose.control-api-auth.yaml)
stack_init "$IMAGE" piavpn-qbt CONTROL_API_USERNAME=qbit "CONTROL_API_PASSWORD=$password"
# As a user would: make secrets copies the password from .env.
SECRETS_DIR="$STACK_WORK/secrets" ENV_FILE="$STACK_WORK/.env" "$STACK_ROOT/scripts/make-secrets.sh" </dev/null >/dev/null
up
check_port "auth"
expect "auth: no answer without the password" "$(in_vpn get http://127.0.0.1:8000/v1/portforward)" "Unauthorized"
expect "auth: the port with it" "$(in_vpn get "http://qbit:$password@127.0.0.1:8000/v1/portforward")" "{\"port\":$(port)}"
logs="$(compose logs vpn 2>&1)"
if grep -q "refused requests with wrong or missing credentials" <<<"$logs"; then
  pass "auth: the refusal is logged"
else
  fail "auth: the refusal is not logged"
fi
if grep -qF "$password" <<<"$logs"; then
  fail "auth: the password is in the vpn container's log"
else
  pass "auth: the password is not in the vpn container's log"
fi
# The vpn container has it as a file, not in its environment.
if docker exec "$(vpn)" sh -c 'env' | grep -qF "$password"; then
  fail "auth: the password is in the vpn container's environment"
else
  pass "auth: the password is not in the vpn container's environment"
fi
expect "auth: its secret file is root's, mode 0400" "$(docker exec "$(vpn)" stat -c '%U %a' /run/secrets/control_api_password)" "root 400"
stack_cleanup

finish qBittorrent
