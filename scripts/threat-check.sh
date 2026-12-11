#!/usr/bin/env bash
# Checks the threat model's traceability table in docs/security.md:
#   - every threat links at least one test;
#   - every linked test, hardening check and CI job still exists;
#   - threat IDs are unique.
# "planned:M<n>" links are allowed (the milestone that delivers the tests)
# and are listed, so the open items stay visible.
set -euo pipefail
cd "$(dirname "$0")/.."

DOC="${THREAT_DOC:-docs/security.md}"  # overridable for testing the checker
HARDENING="test/hardening/run.sh"
LEAK="test/leak/run.sh"
E2E=(test/e2e/run.sh test/e2e/qbittorrent.sh)
WORKFLOW=".github/workflows/ci.yml"
RELEASE=".github/workflows/release.yml"
NIGHTLY=".github/workflows/nightly.yml"
failed=0
planned=()
declare -A seen=()

fail() { echo "FAIL $1" >&2; failed=1; }

# check_link ID LINK: report a link that points at nothing.
check_link() {
  local id="$1" link="$2" kind="${2%%:*}" target="${2#*:}"
  case "$kind" in
    go)
      # go:internal/config.TestName -> func TestName( in internal/config/*_test.go
      local pkg="${target%.*}" fn="${target##*.}"
      if ! grep -qsE "^func ${fn}\(" "$pkg"/*_test.go; then
        fail "$id: $link: no func $fn in $pkg/*_test.go"
      fi ;;
    hardening)
      if ! grep -qF "\"$target" "$HARDENING"; then
        fail "$id: $link: no such check in $HARDENING"
      fi ;;
    leak)
      if ! grep -qF "\"$target\"" "$LEAK"; then
        fail "$id: $link: no such state in $LEAK"
      fi ;;
    e2e)
      if ! grep -qF "echo \"==> $target\"" "${E2E[@]}"; then
        fail "$id: $link: no such section in ${E2E[*]}"
      fi ;;
    ci | release | nightly)
      local file="$WORKFLOW"
      [[ "$kind" == release ]] && file="$RELEASE"
      [[ "$kind" == nightly ]] && file="$NIGHTLY"
      if ! grep -qE "^  ${target}:$" "$file" 2>/dev/null; then
        fail "$id: $link: no job '$target' in $file"
      fi ;;
    planned)
      [[ "$target" =~ ^M[0-9]+$ ]] || fail "$id: $link: use planned:M<number>"
      planned+=("$id ($target)") ;;
    *)
      fail "$id: unknown link type in $link" ;;
  esac
}

count=0
while IFS='|' read -r _ id _ _ _ tests _; do
  id="$(xargs <<<"$id")"
  count=$((count + 1))
  [[ -z "${seen[$id]:-}" ]] || fail "$id is used twice"
  seen[$id]=1

  # Links are the backquoted items in the Tests column.
  # shellcheck disable=SC2016
  links="$(grep -oE '`[a-z]+:[^`]+`' <<<"$tests" | tr -d '`' || true)"
  if [[ -z "$links" ]]; then
    fail "$id has no linked test"
    continue
  fi
  while IFS= read -r link; do
    check_link "$id" "$link"
  done <<<"$links"
done < <(grep -E '^\| T[0-9]+ \|' "$DOC")

if (( count == 0 )); then
  fail "no threats found in $DOC"
fi

echo "$count threats checked; ${#planned[@]} with tests planned in later milestones:"
for p in "${planned[@]}"; do echo "  $p"; done
exit "$failed"
