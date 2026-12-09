#!/usr/bin/env bash
# Creates the secret files Compose passes to the vpn container, owned by root
# with mode 0400. Existing files are kept; only their owner and mode are fixed.
#
# Why root:root 0400: the container drops every capability except NET_ADMIN,
# so its root user can read a file only if root owns it, and nobody else on
# the host should be able to read your PIA password.
#
# Usage: scripts/make-secrets.sh   (SECRETS_DIR defaults to ./secrets)
set -euo pipefail

dir="${SECRETS_DIR:-./secrets}"
SUDO=sudo
[[ "$EUID" -eq 0 ]] && SUDO=""

umask 077
mkdir -p "$dir"
chmod 0700 "$dir"

# write_secret NAME PROMPT SILENT: ask for a value unless the file exists.
write_secret() {
  local name="$1" prompt="$2" silent="$3" file="$dir/$1" value
  if [[ -e "$file" ]]; then
    echo "keeping existing $file"
  else
    if [[ "$silent" == yes ]]; then
      IFS= read -r -s -p "$prompt: " value; echo
    else
      IFS= read -r -p "$prompt: " value
    fi
    [[ -n "$value" ]] || { echo "ERROR: $name cannot be empty" >&2; exit 1; }
    # IFS= keeps leading and trailing spaces, which can be part of a password.
    # The value goes through stdin, so it never appears in a process list.
    printf '%s\n' "$value" | $SUDO tee "$file" >/dev/null
  fi
  $SUDO chown root:root "$file"
  $SUDO chmod 0400 "$file"
}

write_secret pia_username "PIA username (like p1234567)" no
write_secret pia_password "PIA password" yes
echo "Secrets ready in $dir (owned by root, mode 0400)."
