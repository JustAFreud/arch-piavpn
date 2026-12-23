#!/usr/bin/env bash
# Runs every unit test with the race detector, and fails if a test fails or a
# security-critical package is below the coverage floor.
# Usage: scripts/coverage-gate.sh
set -euo pipefail
cd "$(dirname "$0")/.."

FLOOR=85
CRITICAL=(config preflight firewall netcfg pia state supervisor portforward dns api)
failed=0

out="$(go test -race -count=1 -cover ./... 2>&1)" || failed=1
echo "$out"

for name in "${CRITICAL[@]}"; do
  # A package that is gone, renamed or untested has no line, and fails.
  pct="$(sed -nE "s|^ok[[:space:]]+[^[:space:]]+/internal/${name}[[:space:]].*coverage: ([0-9.]+)%.*|\\1|p" <<<"$out")"
  if awk -v p="${pct:-0}" -v f="$FLOOR" 'BEGIN { exit !(p < f) }'; then
    echo "FAIL ${name}: ${pct:-0}% coverage, the floor is ${FLOOR}%" >&2
    failed=1
  else
    echo "ok   ${name}: ${pct}%"
  fi
done
exit "$failed"
