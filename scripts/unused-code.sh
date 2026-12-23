#!/usr/bin/env bash
# Fails if a Go function has no use: one in piavpn that the gateway never
# reaches, even if a test calls it, or one anywhere that nothing reaches.
# (golangci-lint's "unused" cannot tell for names other packages may use.)
#
# Usage: scripts/unused-code.sh
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=../tools.env
. tools.env

deadcode() { go run "golang.org/x/tools/cmd/deadcode@$DEADCODE_VERSION" "$@"; }

# deadcode exits 0 whatever it finds, so its output decides.
gateway="$(deadcode ./cmd/piavpn)"
anywhere="$(deadcode -test -tags fakepia,integration,live ./...)"
if [[ -n "$gateway$anywhere" ]]; then
  [[ -z "$gateway" ]] || printf 'FAIL  the gateway never reaches:\n%s\n' "$gateway" >&2
  [[ -z "$anywhere" ]] || printf 'FAIL  nothing reaches:\n%s\n' "$anywhere" >&2
  echo "Remove it, or move what only tests use into a test file." >&2
  exit 1
fi
echo "ok    every function has a use"
