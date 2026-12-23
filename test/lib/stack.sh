# Shared helpers for tests that start the real compose stack with test
# credentials, against the fake PIA of test/lib/fakepia.yaml. IMAGE must be
# a test build ("make test-image"). Source it (it brings check.sh's pass,
# fail, expect, wait_for and finish), then call stack_init. Needs docker and
# sudo.
#
#   stack_init IMAGE PROJECT [KEY=VALUE ...]   extra .env lines override the defaults
#   STACK_OVERRIDES=(FILE ...)                 extra compose files, from the repository root
#   stack_up ARGS...                           start the fake PIA, its route and the fence, then "compose up ARGS"
#   fence_count                                packets the host kept from leaving this machine
#   compose ARGS...                            docker compose for this stack
#   vpn, vpn_ip                                the vpn container's id, and its address on eth0
#   fakepia ARGS...                            a command for the running fake PIA
#   vpn_status FIELD, port, status_has FIELD TEXT, log_has SERVICE TEXT
#                                              what "piavpn status" and the logs say
#   wait_port, wait_status, wait_new_tunnel    wait for the gateway (see each)
#   probe_build                                build the probe (test/probe), for:
#     in_vpn ARGS...                           the probe from qBittorrent's place
#     from_fakepia ARGS...                     the probe from the fake PIA's side (the internet)
#     standin PORT...                          a stand-in for qBittorrent's listeners
#     squatter SECONDS, squatter_result        a program that tries to take piavpn's ports
#     probe OPTIONS... -- ARGS...              the probe with any other "docker run" options
#   stack_logs                                 the last lines of each service's log
#   stack_cleanup                              stop everything and delete the work dir
#   stack_exit                                 stack_cleanup, and the probe; for "trap stack_exit EXIT"

# shellcheck shell=bash

STACK_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../lib/check.sh
. "$STACK_ROOT/test/lib/check.sh"

stack_init() {
  STACK_IMAGE="$1"
  STACK_PROJECT="$2"
  shift 2
  STACK_WORK="$(mktemp -d)"
  WEBUI_PORT=18080
  STACK_QBT_PASSWORD="$(head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 16)"

  # Test secrets, owned by root with mode 0400 exactly as 'make secrets' does.
  mkdir -p "$STACK_WORK/secrets" "$STACK_WORK/qbittorrent" "$STACK_WORK/downloads"
  printf 'p0000000\n' | sudo tee "$STACK_WORK/secrets/pia_username" >/dev/null
  printf 'not-a-real-password\n' | sudo tee "$STACK_WORK/secrets/pia_password" >/dev/null
  sudo chown root:root "$STACK_WORK/secrets/"*
  sudo chmod 0400 "$STACK_WORK/secrets/"*

  {
    echo "VPN_IMAGE=$STACK_IMAGE"
    echo "PIA_REGIONS=uk,nl"
    echo "WEBUI_PORT=$WEBUI_PORT"
    echo "WEBUI_BIND=127.0.0.1"
    # The tests reach the WebUI from the Docker host, whose address on the
    # stack's network is not a private one here (VPN_SUBNET, below), as it is
    # on a user's.
    echo "WEBUI_ALLOWED_CIDRS=203.0.113.0/24"
    # Documentation ranges, which piavpn's checks accept as public, like
    # PIA's addresses (see test/lib/fakepia.yaml).
    echo "VPN_SUBNET=203.0.113.0/24"
    echo "DNS_PROVIDER=custom"
    echo "DNS_UPSTREAMS=https://$FAKEPIA_IP/dns-query#doh.fakepia.test"
    echo "SECRETS_DIR=$STACK_WORK/secrets"
    echo "QBT_CONFIG_DIR=$STACK_WORK/qbittorrent"
    echo "DOWNLOADS_DIR=$STACK_WORK/downloads"
    echo "QBITTORRENT_WEBUI_PASSWORD=$STACK_QBT_PASSWORD"
    echo "PUID=$(id -u)"
    echo "PGID=$(id -g)"
    for kv in "$@"; do echo "$kv"; done   # later lines win in Compose .env files
  } >"$STACK_WORK/.env"
}

STACK_OVERRIDES=()
compose() {
  local files=(-f "$STACK_ROOT/compose.yaml" -f "$STACK_ROOT/test/lib/fakepia.yaml") f
  for f in "${STACK_OVERRIDES[@]}"; do files+=(-f "$STACK_ROOT/$f"); done
  docker compose -p "$STACK_PROJECT" "${files[@]}" --env-file "$STACK_WORK/.env" "$@"
}

# stack_up ARGS...: start the fake PIA, route its public address through it
# on the host, put up the fence, then "compose up ARGS".
stack_up() {
  compose up -d --wait --wait-timeout 60 fakepia || return 1
  sudo ip route replace "$FAKEPIA_IP/32" via "$FAKEPIA_LINK_IP"
  sudo ip route replace "$FAKEPIA_WEB_IP/32" via "$FAKEPIA_LINK_IP"
  fence_up || return 1
  compose up "$@"
}

# ---- The fence: test traffic stays on this machine --------------------------
#
# The tests send from places that nothing in the stack closes (a container
# next to the gateway, to check that a capture works) and break the kill
# switch on purpose. The Docker host would route all of it to the internet.
# So the host drops what comes from the stack's network and would leave
# through any other interface. The captures still see it: they are on the
# stack's side. The gateway reaches the fake PIA through the host, but on the
# same network, so that passes. The rule is in DOCKER-USER, Docker's chain for
# the user's own rules, which a daemon restart keeps.
STACK_BRIDGE=""
fence() { sudo iptables -w "$1" DOCKER-USER -i "$STACK_BRIDGE" ! -o "$STACK_BRIDGE" -j DROP; }

fence_up() {
  STACK_BRIDGE="$(stack_bridge)" || return 1
  fence -C 2>/dev/null || fence -I
}

fence_down() {
  [[ -n "$STACK_BRIDGE" ]] || return 0
  fence -D 2>/dev/null || true
  STACK_BRIDGE=""
}

# fence_count: how many packets the fence has dropped.
fence_count() {
  sudo iptables -w -nvxL DOCKER-USER | awk -v b="$STACK_BRIDGE" '$3 == "DROP" && $6 == b { print $1 }'
}

# stack_bridge: the host's interface on the stack's network.
stack_bridge() {
  local id
  id="$(docker network inspect --format '{{.Id}}' "${STACK_PROJECT}_vpn")" || return 1
  echo "br-${id:0:12}"
}

stack_cleanup() {
  standin_stop
  squatter_stop
  compose down -v --timeout 5 >/dev/null 2>&1 || true
  fence_down # last: nothing is left to send
  sudo ip route del "$FAKEPIA_IP/32" 2>/dev/null || true
  sudo ip route del "$FAKEPIA_WEB_IP/32" 2>/dev/null || true
  sudo rm -rf "$STACK_WORK"
}

stack_exit() {
  stack_cleanup
  [[ -z "${PROBE_DIR:-}" ]] || rm -rf "$PROBE_DIR"
}

# stack_logs: the last lines of each service's log, for failure reports.
stack_logs() {
  compose ps
  compose logs --tail 60
}

# The fake PIA's public address, and its address on the vpn network
# (test/lib/fakepia.yaml).
FAKEPIA_IP=198.51.100.10
FAKEPIA_WEB_IP=198.51.100.11 # its web API (token, server list)
FAKEPIA_LINK_IP=203.0.113.10

vpn() { compose ps -q vpn; }
vpn_ip() { docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(vpn)"; }

# fakepia ARGS...: a command for the running fake PIA (test/fakepia/cmd/fakepia).
fakepia() { docker exec "$(compose ps -q fakepia)" fakepia "$@"; }

# vpn_status FIELD: one field of "piavpn status" in the vpn container.
vpn_status() {
  docker exec "$(vpn)" piavpn status 2>/dev/null | sed -n "s/^$1: *//p"
}

# status_has FIELD TEXT: that field of "piavpn status" contains TEXT.
status_has() { [[ "$(vpn_status "$1")" == *"$2"* ]]; }

# log_has SERVICE TEXT: the service's log contains TEXT (a grep pattern).
# The log is read whole first: "grep -q" stops at the first match, and with
# pipefail the writer's SIGPIPE would fail a pipeline.
log_has() { grep -q -- "$2" <<<"$(compose logs "$1" 2>&1)"; }

# port: the forwarded port in "piavpn status", or nothing.
port() { vpn_status port | sed -n 's/^\([0-9][0-9]*\) .*/\1/p'; }

# wait_port OLD [TIMEOUT]: wait for a forwarded port other than OLD ("" for
# any), and print it.
wait_port() {
  local deadline=$((SECONDS + ${2:-60})) p
  while :; do
    p="$(port)"
    if [[ -n "$p" && "$p" != "$1" ]]; then echo "$p"; return 0; fi
    if (( SECONDS >= deadline )); then
      echo "no new forwarded port within ${2:-60} s (port '$p', error '$(vpn_status "port error")')" >&2
      return 1
    fi
    sleep 1
  done
}

# wait_status STATE [TIMEOUT]: wait until the tunnel is in STATE.
wait_status() {
  local deadline=$((SECONDS + ${2:-120}))
  until [[ "$(vpn_status state)" == "$1" ]]; do
    if (( SECONDS >= deadline )); then
      echo "timed out waiting for $1 (state: '$(vpn_status state)', last error: '$(vpn_status "last error")')" >&2
      return 1
    fi
    sleep 1
  done
}

# wait_new_tunnel OLD_IP [TIMEOUT]: wait for a connection with a new key (the
# fake hands out a new tunnel address for each key). State and address come
# from one reading: read separately, a reconnect between the two reads would
# pair the old CONNECTED with the empty address of the next state.
wait_new_tunnel() {
  local deadline=$((SECONDS + ${2:-90})) st state ip
  while :; do
    st="$(docker exec "$(vpn)" piavpn status 2>/dev/null || true)"
    state="$(sed -n 's/^state: *//p' <<<"$st")"
    ip="$(sed -n 's/^tunnel ip: *//p' <<<"$st")"
    [[ "$state" == CONNECTED && -n "$ip" && "$ip" != "$1" ]] && return 0
    if (( SECONDS >= deadline )); then
      echo "no new connection within ${2:-90} s (state '$state', last error '$(vpn_status "last error")')" >&2
      return 1
    fi
    sleep 1
  done
}

# ---- The probe (test/probe), run in the stack's network namespaces ----------

probe_build() {
  PROBE_DIR="$(mktemp -d)"
  # Readable by all: root in the vpn container has no CAP_DAC_OVERRIDE
  # (test/e2e/compose.squatter-first.yaml runs the probe there).
  chmod 755 "$PROBE_DIR"
  (cd "$STACK_ROOT" && CGO_ENABLED=0 go build -o "$PROBE_DIR/probe" ./test/probe)
}

# probe OPTIONS... -- ARGS...: "docker run OPTIONS" of the probe with ARGS.
probe() {
  local options=()
  while [[ "$1" != -- ]]; do options+=("$1"); shift; done
  docker run "${options[@]}" -v "$PROBE_DIR:/probe:ro" --entrypoint /probe/probe "$STACK_IMAGE" "${@:2}"
}

# What qBittorrent's container may do (compose.yaml), for a probe in its place.
AS_QBITTORRENT=(--cap-drop NET_RAW --security-opt no-new-privileges:true)

# in_vpn ARGS...: the probe from qBittorrent's place in the vpn container's
# namespace, with its privileges (no NET_RAW, no new privileges), its output
# on one line: "in_vpn get URL", "in_vpn put URL BODY", "in_vpn resolve
# NAME", "in_vpn dns SERVER udp|tcp". Its errors are dropped: an empty
# output means the action failed.
in_vpn() {
  probe --rm --network "container:$(vpn)" "${AS_QBITTORRENT[@]}" -- "$@" 2>/dev/null | tr -d '\n' || true
}

# from_fakepia ARGS...: the probe from the fake PIA's network namespace, as a
# peer on the internet reaches us through PIA: "from_fakepia get URL",
# "from_fakepia dial ADDRESS". Its exit status is the probe's.
from_fakepia() {
  probe --rm --network "container:$(compose ps -q fakepia)" -- "$@" 2>/dev/null | tr -d '\n'
}

# standin PORT...: a stand-in for qBittorrent in the vpn container's
# namespace, with its privileges: an HTTP server on each PORT. It replaces
# an earlier one; stack_cleanup removes it.
standin() {
  standin_stop
  probe -d --name "$STACK_PROJECT-standin" --network "container:$(vpn)" "${AS_QBITTORRENT[@]}" -- serve "$@" >/dev/null
  sleep 1 # its ports are open by then
}

# -v: the image declares VOLUME /state, which would otherwise outlive the container.
standin_stop() { docker rm -f -v "${STACK_PROJECT:-}-standin" >/dev/null 2>&1 || true; }

# squatter SECONDS: a program in the vpn container's namespace, with
# qBittorrent's privileges, that tries for SECONDS to take piavpn's own
# ports (test/probe/squat.go), in the background.
squatter() {
  squatter_stop
  probe -d --name "$STACK_PROJECT-squat" --network "container:$(vpn)" "${AS_QBITTORRENT[@]}" -- squat "$1" >/dev/null
}

# squatter_result: wait for the squatter to finish, print its summary ("took
# N, received M"), and remove it.
squatter_result() {
  docker wait "$STACK_PROJECT-squat" >/dev/null
  docker logs "$STACK_PROJECT-squat" 2>&1 | sed -n 's/^squat: done: //p'
  squatter_stop
}

squatter_stop() { docker rm -f -v "${STACK_PROJECT:-}-squat" >/dev/null 2>&1 || true; }
