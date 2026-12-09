# Shared helpers for tests that start the real compose stack with test
# credentials. Source it, then call stack_init. Needs docker and sudo.
#
#   stack_init IMAGE PROJECT [KEY=VALUE ...]   extra .env lines override the defaults
#   compose ARGS...                            docker compose for this stack
#   stack_cleanup                              stop everything and delete the work dir

# shellcheck shell=bash

STACK_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

stack_init() {
  STACK_IMAGE="$1"
  STACK_PROJECT="$2"
  shift 2
  STACK_WORK="$(mktemp -d)"
  WEBUI_PORT=18080

  # Test secrets, owned by root with mode 0400 exactly as 'make secrets' does.
  mkdir -p "$STACK_WORK/secrets" "$STACK_WORK/qbittorrent" "$STACK_WORK/downloads"
  printf 'p0000000\n' | sudo tee "$STACK_WORK/secrets/pia_username" >/dev/null
  printf 'not-a-real-password\n' | sudo tee "$STACK_WORK/secrets/pia_password" >/dev/null
  sudo chown root:root "$STACK_WORK/secrets/"*
  sudo chmod 0400 "$STACK_WORK/secrets/"*

  {
    echo "VPN_IMAGE=$STACK_IMAGE"
    echo "PIA_REGIONS=uk"
    echo "WEBUI_PORT=$WEBUI_PORT"
    echo "WEBUI_BIND=127.0.0.1"
    echo "VPN_SUBNET=172.29.250.0/24"
    echo "SECRETS_DIR=$STACK_WORK/secrets"
    echo "QBT_CONFIG_DIR=$STACK_WORK/qbittorrent"
    echo "DOWNLOADS_DIR=$STACK_WORK/downloads"
    echo "PUID=$(id -u)"
    echo "PGID=$(id -g)"
    for kv in "$@"; do echo "$kv"; done   # later lines win in Compose .env files
  } >"$STACK_WORK/.env"
}

compose() {
  docker compose -p "$STACK_PROJECT" -f "$STACK_ROOT/compose.yaml" --env-file "$STACK_WORK/.env" "$@"
}

stack_cleanup() {
  compose down -v --timeout 5 >/dev/null 2>&1 || true
  sudo rm -rf "$STACK_WORK"
}

# stack_logs: the last lines of each service's log, for failure reports.
stack_logs() {
  compose ps
  compose logs --tail 60
}
