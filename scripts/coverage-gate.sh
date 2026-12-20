#!/usr/bin/env bash
# Fails if a security-critical package is below the coverage floor.
# Usage: scripts/coverage-gate.sh   (runs the tests itself)
#
# Packages are listed here as they are created; a listed package that does
# not exist yet is skipped.
set -euo pipefail
cd "$(dirname "$0")/.."

FLOOR=85
CRITICAL=(config preflight firewall netcfg pia state supervisor portforward dns api)
failed=0

for name in "${CRITICAL[@]}"; do
  pkg="./internal/${name}"
  [[ -d "$pkg" ]] || continue
  if ! out="$(go test -count=1 -cover "$pkg" 2>&1)"; then
    # A failing test would otherwise end the script with no word of why.
    echo "$out" >&2
    echo "FAIL ${name}: its tests fail" >&2
    failed=1
    continue
  fi
  pct="$(grep -oE 'coverage: [0-9.]+%' <<<"$out" | grep -oE '[0-9.]+' || echo 0)"
  if awk -v p="$pct" -v f="$FLOOR" 'BEGIN { exit !(p < f) }'; then
    echo "FAIL ${name}: ${pct}% coverage, the floor is ${FLOOR}%" >&2
    failed=1
  else
    echo "ok   ${name}: ${pct}%"
  fi
done
exit "$failed"
