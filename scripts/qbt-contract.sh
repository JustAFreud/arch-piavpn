#!/usr/bin/env bash
# Prints what qBittorrent's image asks of piavpn's control API, read from the
# image's own scripts, one sorted line each:
#   request METHOD PATH   a request it sends to the control API
#   reads FIELD           a JSON field it reads from an answer (jq -r '.FIELD')
#   setting NAME          a GLUETUN_* setting it reads
#
# internal/api/testdata/qbittorrent-contract.txt holds the contract we serve,
# and internal/api's tests check every request and field in it. The nightly
# job compares the newest image's contract with that file: any difference,
# even a harmless one, opens an issue for a person to look at.
#
# Usage: scripts/qbt-contract.sh IMAGE                     print the contract
#        scripts/qbt-contract.sh IMAGE --check FIXTURE     compare; exit 1 on drift
#        scripts/qbt-contract.sh IMAGE --write FIXTURE     replace FIXTURE's lines,
#                                                          keeping its # comments
set -euo pipefail

image="${1:?usage: scripts/qbt-contract.sh IMAGE [--check FIXTURE]}"
work="$(mktemp -d)"
container=""
cleanup() {
  [[ -z "$container" ]] || docker rm -f -v "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# The scripts that talk to the control API: the start script, the port
# script and its helpers. Their tests (tests/*.bats) are left out.
container="$(docker create "$image")"
for path in /usr/bin/init.sh /home/nobody /usr/local/bin/system/scripts/docker; do
  mkdir -p "$work/fs$(dirname "$path")"
  docker cp -q "$container:$path" "$work/fs$path" 2>/dev/null || true
done
mapfile -t scripts < <(find "$work/fs" -name '*.sh' -not -path '*/tests/*' | sort)
[[ ${#scripts[@]} -gt 0 ]] || { echo "no scripts found in $image" >&2; exit 1; }

contract() {
  # Requests: the scripts set control_server_url to http://127.0.0.1:PORT/v1
  # (or a full path under it), then call "${control_server_url}/rest".
  awk '
    /control_server_url="http:\/\/127\.0\.0\.1:/ {
      if (match($0, /\/v1[^"]*/)) base = substr($0, RSTART, RLENGTH)
    }
    /curl[_a-z]* "\$\{control_server_url\}/ {
      match($0, /\$\{control_server_url\}[^"]*/)
      path = base substr($0, RSTART + 21, RLENGTH - 21)
      print "request", ($0 ~ /-X PUT/ ? "PUT" : "GET"), path
    }
  ' "${scripts[@]}"
  # Fields, from the scripts that call the control API only (others query
  # GitHub and the like). Some are qBittorrent's own (listen_port): the
  # tests list those.
  local callers
  mapfile -t callers < <(grep -l 'control_server_url' "${scripts[@]}")
  grep -ohE "jq -r '\.[a-z_]+'" "${callers[@]}" | sed -E "s/jq -r '\.([a-z_]+)'/reads \1/"
  grep -ohE '\bGLUETUN_[A-Z_]+' "${scripts[@]}" | sed 's/^/setting /'
}

mode="${2:-print}"
fixture="${3:-}"
[[ "$mode" == print || -n "$fixture" ]] || { echo "$mode needs the fixture file" >&2; exit 2; }
case "$mode" in
  print)
    contract | sort -u ;;
  --write)
    { grep '^#' "$fixture"; contract | sort -u; } >"$work/new"
    cat "$work/new" >"$fixture" ;;
  --check)
    if diff -u <(grep -vE '^(#|$)' "$fixture") <(contract | sort -u) >"$work/diff"; then
      echo "qBittorrent's image ($image) asks for nothing new of the control API"
    else
      echo "qBittorrent's image ($image) changed what it asks of the control API"
      echo "(- in $fixture, + in the image):"
      cat "$work/diff"
      exit 1
    fi ;;
  *)
    echo "unknown option $mode" >&2
    exit 2 ;;
esac
