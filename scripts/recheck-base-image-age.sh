#!/usr/bin/env bash
# Re-runs the "base image age" check (scripts/base-image-age.sh) on
# Renovate's open pull requests where it last failed. A new base image is
# held there until it is 3 days old, but nothing else re-runs a check on an
# unchanged pull request: without this, Renovate's base image update would
# wait for the next push to its branch. Once the check passes, GitHub's
# auto-merge (which Renovate turns on) merges the pull request when every
# required check is green.
#
# Only that one job is re-run, on the pull request's own commit, with the
# permissions it always has.
#
# Usage: scripts/recheck-base-image-age.sh   (needs gh, logged in, with
#        actions: write; GITHUB_REPOSITORY names the repository)
set -euo pipefail

repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY names the repository (owner/name)}"
check="base image age"

prs="$(gh pr list --repo "$repo" --author "app/renovate" --state open --json number,headRefOid \
  --jq '.[] | "\(.number) \(.headRefOid)"')"
if [[ -z "$prs" ]]; then
  echo "no open Renovate pull requests"
  exit 0
fi
while read -r pr sha; do
  # Each run of the job is a check run of its own; only the latest counts.
  job="" status="" conclusion=""
  read -r job status conclusion < <(gh api -X GET "repos/$repo/commits/$sha/check-runs" -f check_name="$check" \
    --jq '[.check_runs[]] | max_by(.id) // empty | "\(.id) \(.status) \(.conclusion // "")"' </dev/null) || true
  case "$job:$status:$conclusion" in
    ::)
      echo "#$pr: no \"$check\" check yet" ;;
    *:completed:failure)
      echo "#$pr: \"$check\" failed; running it again"
      gh run rerun --repo "$repo" --job "$job" </dev/null ;;
    *)
      echo "#$pr: \"$check\" is $status${conclusion:+ ($conclusion)}; nothing to do" ;;
  esac
done <<<"$prs"
