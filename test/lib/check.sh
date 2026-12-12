# Reporting for the test suites: one line per check, and a summary at the
# end. Source it (stack.sh does), then:
#
#   pass DESCRIPTION                   an "ok" line
#   fail DESCRIPTION                   a "FAIL" line, counted
#   expect DESCRIPTION ACTUAL WANTED   pass if they are equal, else fail showing both
#   wait_for SECONDS COMMAND...        run COMMAND every second until it succeeds;
#                                      non-zero if it never does within SECONDS
#   finish NAME                        the summary; exits 1 if any check failed

# shellcheck shell=bash

failures=0

pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1" >&2; failures=$((failures + 1)); }

expect() {
  if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1 (got '$2', want '$3')"; fi
}

wait_for() {
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    (( SECONDS >= deadline )) && return 1
    sleep 1
  done
}

finish() {
  if (( failures > 0 )); then
    echo "$failures $1 check(s) failed" >&2
    exit 1
  fi
  echo "$1 passed"
}
