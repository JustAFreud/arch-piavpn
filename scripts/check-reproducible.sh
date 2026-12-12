#!/usr/bin/env bash
# Checks that a published image's piavpn binary is exactly what its source
# builds: it rebuilds the commit the image names (its revision label), with
# the version it was given, and compares the two binaries byte for byte.
# A difference means the build is not reproducible, or the image was not
# built from that source.
#
# The base image and the package snapshot (so the Go compiler too) are
# pinned in the Dockerfile, so the rebuild uses the same toolchain.
#
# IMAGE must already be pulled. Run it from a clone that has the commit.
#
# Usage: scripts/check-reproducible.sh IMAGE
set -euo pipefail

image="${1:?usage: scripts/check-reproducible.sh IMAGE}"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
containers=()
# -v: the image declares VOLUME /state, which would otherwise outlive the container.
cleanup() {
  for c in "${containers[@]}"; do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
  git -C "$root" worktree remove --force "$work/src" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

label() { docker image inspect --format "{{index .Config.Labels \"org.opencontainers.image.$1\"}}" "$image"; }
revision="$(label revision)"
version="$(label version)"
[[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { echo "$image has no revision label" >&2; exit 1; }
# The version goes into a shell command in the Dockerfile: only plain characters.
[[ "$version" =~ ^[0-9A-Za-z._-]{1,64}$ ]] || { echo "$image has an unexpected version label" >&2; exit 1; }
echo "rebuilding $revision (version $version)"

binary() { # binary IMAGE DEST: copy piavpn out of IMAGE
  local c
  c="$(docker create "$1")"
  containers+=("$c")
  docker cp -q "$c:/usr/local/bin/piavpn" "$2"
}

git -C "$root" worktree add --detach "$work/src" "$revision" >/dev/null
docker build -q --build-arg "VERSION=$version" -t arch-piavpn:rebuild "$work/src" >/dev/null
binary "$image" "$work/published"
binary arch-piavpn:rebuild "$work/rebuilt"

published="$(sha256sum <"$work/published" | cut -d' ' -f1)"
rebuilt="$(sha256sum <"$work/rebuilt" | cut -d' ' -f1)"
echo "published: $published"
echo "rebuilt:   $rebuilt"
if [[ "$published" != "$rebuilt" ]]; then
  # The first line of "go version -m" is the file's path: leave it out.
  if diff <(go version -m "$work/published" | tail -n +2) <(go version -m "$work/rebuilt" | tail -n +2) >"$work/info"; then
    echo "the binaries differ, with the same Go version, build settings and modules: the code differs"
  else
    echo "the binaries differ; their build information (< published, > rebuilt):"
    cat "$work/info"
  fi
  exit 1
fi
echo "the published binary is exactly what $revision builds"
