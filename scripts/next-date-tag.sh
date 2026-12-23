#!/usr/bin/env bash
# Prints the date tag for a new release of IMAGE: DAY (YYYYMMDD) if no image
# has it yet, else DAY.2, DAY.3, ... A date tag is never reused, so it always
# names one image and rolling back to it is exact.
#
# Needs a registry login that can read IMAGE, and IMAGE must exist (the
# release workflow has pushed the image by digest before), so "not found" can
# only mean the tag is free.
#
# Usage: scripts/next-date-tag.sh IMAGE DAY
set -euo pipefail

image="$1"
day="$2"
[[ "$day" =~ ^[0-9]{8}$ ]] || { echo "DAY must be YYYYMMDD" >&2; exit 2; }

# exists TAG: whether IMAGE:TAG exists. Only "not found" means it does not;
# any other error (no access, no network) stops the release, so a date tag
# is never reused because the registry could not be asked.
exists() {
  local out
  if out="$(docker buildx imagetools inspect "$image:$1" 2>&1 >/dev/null)"; then
    return 0
  fi
  [[ "$out" == *": not found"* ]] && return 1
  echo "cannot tell whether $image:$1 exists: $out" >&2
  exit 1
}

tag="$day"
n=1
while exists "$tag"; do
  n=$((n + 1))
  tag="$day.$n"
done
echo "$tag"
