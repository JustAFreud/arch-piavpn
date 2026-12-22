#!/usr/bin/env bash
# Checks that renovate.json keeps what reaches a signed release without a
# person in check (docs/security.md, T31):
#   - every automerged update waits 3 days: by Renovate's minimum release
#     age, or, for the Arch base image (Renovate has no release dates for
#     ghcr.io images), by CI's base image age check, which must exist and be
#     re-run on waiting pull requests;
#   - GitHub Actions, BuildKit and its SBOM scanner are never automerged;
#   - nor are security updates: Renovate opens them without the wait.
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
check "every automerging rule waits a minimum release age, or is the Arch base image alone" \
  '[.packageRules[] | select(.automerge == true and (.minimumReleaseAge // "") == "")
    | select(.matchDepNames != ["ghcr.io/archlinux/archlinux"])] | length == 0'
# Renovate's own defaults for security updates have no minimum release age, and
# vulnerabilityAlerts is applied over every package rule.
check "security updates, which do not wait, are not automerged" \
  '.vulnerabilityAlerts.automerge == false'
# grep_check DESCRIPTION FILE PATTERN: FILE has a line matching PATTERN.
grep_check() {
  if grep -qE -- "$3" "$2"; then echo "ok    $1"; else echo "FAIL  $1" >&2; failed=1; fi
}
grep_check "CI holds a new Arch base image for 3 days (job base-image-age)" \
  .github/workflows/ci.yml 'run: COSIGN="\$RUNNER_TEMP/cosign" scripts/base-image-age.sh$'
grep_check "the release waits for the base image age check" \
  .github/workflows/ci.yml '^    needs: \[.*\bbase-image-age\b'
grep_check "a schedule re-runs the base image age check on waiting pull requests" \
  .github/workflows/base-image-age.yml 'run: scripts/recheck-base-image-age.sh$'
check "GitHub Actions are not automerged" \
  'auto as $a | last_off("matchManagers"; "github-actions") > $a'
for image in docker.io/moby/buildkit docker.io/docker/buildkit-syft-scanner; do
  check "$image is not automerged" 'auto as $a | last_off("matchDepNames"; $v) > $a' "$image"
done
exit "$failed"
