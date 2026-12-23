#!/usr/bin/env bash
# Checks that an Arch Linux base image was signed by Arch's own release
# pipeline, before anything is built from it. Prints the signatures cosign
# verified, as JSON (scripts/base-image-age.sh reads their log time).
#
# Usage: scripts/verify-base-image.sh [IMAGE]    (default: the Dockerfile's BASE_IMAGE)
# COSIGN names the cosign binary (default: cosign on PATH).
set -euo pipefail

image="${1:-$(sed -n 's/^ARG BASE_IMAGE=//p' "$(dirname "$0")/../Dockerfile")}"
[[ -n "$image" ]] || { echo "FAIL  no BASE_IMAGE in the Dockerfile" >&2; exit 1; }
"${COSIGN:-cosign}" verify "$image" \
  --certificate-oidc-issuer https://gitlab.archlinux.org \
  --certificate-identity-regexp '^https://gitlab\.archlinux\.org/archlinux/archlinux-docker//\.gitlab-ci\.yml@refs/tags/v[0-9.]+$'
