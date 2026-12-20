#!/usr/bin/env bash
# Holds a new Arch Linux base image until it has been public for 3 days:
# time for a compromised release to be found and pulled before it reaches a
# signed piavpn release (docs/security.md, T31). Renovate merges base image
# updates on its own, but cannot wait for them itself: it has no release
# dates for images on ghcr.io.
#
# The age is not read from the tag or the image's "created" field, which the
# publisher chooses. It comes from the transparency log: the time Rekor
# logged the image's signature by Arch Linux's release pipeline, which cosign
# checks against Rekor's own signature while it verifies the image. With
# several such signatures, the first counts.
#
# Usage: scripts/base-image-age.sh [IMAGE]    (default: the Dockerfile's BASE_IMAGE)
#        scripts/base-image-age.sh --self-test
# --self-test verifies the image the same way, then checks this script holds
# it just under 3 days after its signature and lets it through at 3 days.
# COSIGN names the cosign binary (default: cosign on PATH).
#
# CI runs it as the "base image age" check; a scheduled workflow re-runs the
# check on Renovate's waiting pull requests (scripts/recheck-base-image-age.sh).
set -euo pipefail
cd "$(dirname "$0")/.."

min_age=$((3 * 24 * 3600))
cosign="${COSIGN:-cosign}"

self_test=0
if [[ "${1:-}" == --self-test ]]; then
  self_test=1
  shift
fi
image="${1:-$(sed -n 's/^ARG BASE_IMAGE=//p' Dockerfile)}"
[[ -n "$image" ]] || { echo "FAIL  no BASE_IMAGE in the Dockerfile" >&2; exit 1; }

# signed_at IMAGE: when Rekor first logged a signature of IMAGE by Arch
# Linux's release pipeline (Unix time). The identity is the one the image
# job in ci.yml and release.yml verify.
signed_at() {
  local out
  if ! out="$("$cosign" verify "$1" \
    --certificate-oidc-issuer https://gitlab.archlinux.org \
    --certificate-identity-regexp '^https://gitlab\.archlinux\.org/archlinux/archlinux-docker//\.gitlab-ci\.yml@refs/tags/v[0-9.]+$' \
    2>/dev/null)"; then
    echo "FAIL  $1 is not signed by Arch Linux's release pipeline" >&2
    return 1
  fi
  # cosign prints the verified signatures; each carries the Rekor entry's
  # time, which cosign checked against Rekor's signature ("verified offline").
  local first
  first="$(jq -r '[.[].optional.Bundle.Payload.integratedTime | numbers] | min // empty' <<<"$out")"
  if [[ -z "$first" ]]; then
    echo "FAIL  cosign verified $1, but reported no transparency-log time for its signature;" >&2
    echo "      a new cosign or signature format may report it elsewhere (docs/maintenance.md)" >&2
    return 1
  fi
  echo "$first"
}

# old_enough SIGNED_AT NOW: whether an image signed at SIGNED_AT may be used at NOW.
old_enough() { (($2 - $1 >= min_age)); }

when() { date -u -d "@$1" '+%Y-%m-%d %H:%M UTC'; }

first="$(signed_at "$image")"

if ((self_test)); then
  failed=0
  if old_enough "$first" $((first + min_age - 1)); then
    echo "FAIL  self-test: an image signed 1 s less than 3 days ago is let through" >&2
    failed=1
  else
    echo "ok    self-test: an image signed 1 s less than 3 days ago is held"
  fi
  if old_enough "$first" $((first + min_age)); then
    echo "ok    self-test: an image signed 3 days ago is let through"
  else
    echo "FAIL  self-test: an image signed 3 days ago is held" >&2
    failed=1
  fi
  exit "$failed"
fi

now="$(date +%s)"
if old_enough "$first" "$now"; then
  echo "ok    the base image was first signed $(when "$first"), $(((now - first) / 86400)) days ago"
else
  echo "FAIL  the base image was first signed $(when "$first"), less than 3 days ago." >&2
  echo "      It is held until $(when $((first + min_age))); Renovate's pull request merges after that" >&2
  echo "      (the check is re-run every 6 hours: .github/workflows/base-image-age.yml)." >&2
  exit 1
fi
