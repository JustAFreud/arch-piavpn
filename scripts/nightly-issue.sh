#!/usr/bin/env bash
# Keeps one GitHub issue per scheduled check, so a failure is seen once,
# not every night:
#   open TITLE FILE [ADVICE]
#                     a failure: open an issue with FILE's text (and ADVICE,
#                     a line on what to do, above it), or, if one with TITLE
#                     is open already, comment only when the text has changed
#                     (a new finding)
#   close TITLE       a pass: close the open issue with TITLE, if any
#
# Issues carry the "nightly" label. The run's address is added to each post.
# Needs gh, with GH_TOKEN allowed to write issues, and GITHUB_REPOSITORY.
#
# Usage: scripts/nightly-issue.sh open TITLE FILE [ADVICE] | close TITLE
set -euo pipefail

action="${1:?usage: nightly-issue.sh open TITLE FILE [ADVICE] | close TITLE}"
title="${2:?missing TITLE}"
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}"
run="${GITHUB_SERVER_URL:-https://github.com}/$repo/actions/runs/${GITHUB_RUN_ID:-0}"
label="nightly"

# The open issue with exactly this title, if any (search is fuzzy, so the
# title is compared again).
existing() {
  gh issue list --repo "$repo" --state open --label "$label" --search "in:title $title" \
    --json number,title | jq -r --arg t "$title" '.[] | select(.title == $t) | .number' | head -1
}

case "$action" in
  open)
    file="${3:?missing FILE}"
    # GitHub's limit is 65536 characters; keep the end, where errors are.
    text="$(tail -c 60000 "$file")"
    # The finding's fingerprint, so an unchanged finding is not posted again.
    mark="<!-- nightly-finding $(printf '%s' "$text" | sha256sum | cut -c1-16) -->"
    # A fence longer than any run of backticks in the text, so the text
    # cannot close it and be rendered (links, mentions).
    fence='```'
    while [[ "$text" == *"$fence"* ]]; do fence+='`'; done
    body="$(printf '%s\n%s\n\n%s\n%s\n%s\n\nRun: %s\n' "$mark" "${4:-}" "$fence" "$text" "$fence" "$run")"
    number="$(existing)"
    if [[ -z "$number" ]]; then
      gh label create "$label" --repo "$repo" --color B60205 \
        --description "Found by a scheduled check" >/dev/null 2>&1 || true
      gh issue create --repo "$repo" --title "$title" --label "$label" --body "$body"
    elif gh issue view "$number" --repo "$repo" --json body,comments \
      --jq '[.body] + [.comments[].body] | join("\n")' | grep -qF "$mark"; then
      echo "issue #$number already has this finding"
    else
      gh issue comment "$number" --repo "$repo" --body "$body"
    fi
    ;;
  close)
    number="$(existing)"
    if [[ -n "$number" ]]; then
      gh issue close "$number" --repo "$repo" --comment "Passed again: $run"
    fi
    ;;
  *)
    echo "unknown action $action" >&2
    exit 2
    ;;
esac
