#!/usr/bin/env bash
# Checks the Dockerfile: with hadolint, and that it names no build frontend.
# A "# syntax=" line makes BuildKit download the program that reads the
# Dockerfile and decides every build step. It would come from a tag that can
# move, and Renovate does not follow such a line. Without one, BuildKit uses
# its own, which tools.env pins with it (docs/security.md, T31).
#
# Usage: scripts/dockerfile-check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=../tools.env
. tools.env

if frontend="$(grep -iE '^#[[:space:]]*syntax[[:space:]]*=' Dockerfile)"; then
  echo "FAIL  the Dockerfile names a build frontend: $frontend" >&2
  exit 1
fi
echo "ok    the build uses the frontend inside the pinned BuildKit"
docker run --rm -i "$HADOLINT_IMAGE" <Dockerfile
echo "ok    hadolint"
