#!/usr/bin/env bash
# Checks that renovate.json keeps what reaches a signed release without a
# person in check (docs/security.md, T31):
#   - automerged patch and digest updates wait a minimum release age;
#   - GitHub Actions, BuildKit and its SBOM scanner are never automerged.
# Renovate applies packageRules in order, the later winning, so each
# exception must come after the automerge rule.
# shellcheck disable=SC2016 # the single-quoted $ are jq's, not the shell's
set -euo pipefail
cd "$(dirname "$0")/.."

defs='
  # auto: the index of the rule that automerges digest updates.
  def auto: .packageRules | map(.automerge == true and ((.matchUpdateTypes // []) | index("digest") != null)) | index(true);
  # last_off(f; v): the index of the last rule turning automerge off for v in field f.
  def last_off(f; v): [.packageRules | to_entries[] | select(.value.automerge == false and ((.value[f] // []) | index(v) != null)) | .key] | max // -1;
'
failed=0
check() { # check DESCRIPTION JQ-EXPRESSION [ARG]
  if jq -e --arg v "${3:-}" "$defs $2" renovate.json >/dev/null; then
    echo "ok    $1"
  else
    echo "FAIL  $1" >&2
    failed=1
  fi
}

check "automerged updates wait a minimum release age" \
  'auto as $a | $a != null and ((.packageRules[$a].minimumReleaseAge // "") != "")'
check "GitHub Actions are not automerged" \
  'auto as $a | last_off("matchManagers"; "github-actions") > $a'
for image in docker.io/moby/buildkit docker.io/docker/buildkit-syft-scanner; do
  check "$image is not automerged" 'auto as $a | last_off("matchDepNames"; $v) > $a' "$image"
done
exit "$failed"
