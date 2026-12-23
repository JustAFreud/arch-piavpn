#!/usr/bin/env bash
# Decides whether a commit on main is released: whether anything that goes
# into the image changed since the commit the published image was built
# from (its revision label). Prints "release=true" or "release=false", for
# $GITHUB_OUTPUT, and says why on stderr.
#
#   - No published image, or a revision this clone does not have: release.
#   - The commit is the published one, or older (an ancestor of it): do not
#     release; "latest" never moves back.
#   - Otherwise: release if a file that goes into the image changed. Tests
#     never reach the image (.dockerignore).
#
# Needs the full history (checkout with fetch-depth: 0) and docker buildx.
#
# Usage: scripts/release-needed.sh IMAGE COMMIT
#   e.g. scripts/release-needed.sh ghcr.io/justafreud/arch-piavpn:latest "$GITHUB_SHA"
set -euo pipefail

image="${1:?usage: scripts/release-needed.sh IMAGE COMMIT}"
commit="${2:?usage: scripts/release-needed.sh IMAGE COMMIT}"

decide() { echo "$2" >&2; echo "release=$1"; exit 0; }

# The files that go into the image, and those that choose its tools, tag it and
# verify it. Keep in step with the Dockerfile and release.yml.
IMAGE_INPUTS=(
  Dockerfile go.mod go.sum cmd internal assets tools.env
  scripts/install-tool.sh scripts/verify-base-image.sh scripts/next-date-tag.sh
  scripts/verify-release.sh .github/workflows/release.yml
  ':(exclude,glob)**/*_test.go' ':(exclude,glob)**/testdata/**'
)

git cat-file -e "${commit}^{commit}" 2>/dev/null || { echo "unknown commit $commit" >&2; exit 1; }

if ! published="$(docker buildx imagetools inspect "$image" \
  --format '{{ index .Image.Config.Labels "org.opencontainers.image.revision" }}' 2>&1)"; then
  # Only a missing image means "never released"; any other error stops here.
  if [[ "$published" == *"not found"* ]]; then
    decide true "$image does not exist yet"
  fi
  echo "cannot read $image: $published" >&2
  exit 1
fi
[[ "$published" =~ ^[0-9a-f]{40}$ ]] || decide true "$image has no revision label"
git cat-file -e "${published}^{commit}" 2>/dev/null ||
  decide true "$image was built from $published, which is not in this history"
git merge-base --is-ancestor "$commit" "$published" &&
  decide false "$image was built from $published, which already contains $commit"

changed="$(git diff --name-only "$published" "$commit" -- "${IMAGE_INPUTS[@]}")"
[[ -n "$changed" ]] || decide false "nothing that goes into the image changed since $published"
decide true "changed since $published: $(tr '\n' ' ' <<<"$changed")"
