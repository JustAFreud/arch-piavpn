#!/usr/bin/env bash
# Creates the secret files Compose passes to the vpn container, owned by root
# with mode 0400. Existing files are kept; only their owner and mode are fixed.
# The optional control API password is the exception: it is copied from
# CONTROL_API_PASSWORD in .env each time (see compose.control-api-auth.yaml).
#
# Why root:root 0400: the container drops every capability except NET_ADMIN,
# so its root user can read a file only if root owns it, and nobody else on
# the host should be able to read your PIA password.
#
# Usage: make secrets, or scripts/make-secrets.sh from any directory.
# ENV_FILE defaults to the .env next to compose.yaml. SECRETS_DIR, from the
# environment or else from that .env (where Compose reads it), defaults to
# secrets/ next to compose.yaml.
#
# "make qbt-api-key" (scripts/make-secrets.sh qbt-api-key) asks for
# qBittorrent's API key instead and replaces the qbt_api_key file (see
# compose.qbt-push.yaml).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
env_file="${ENV_FILE:-$root/.env}"
# env_value NAME: NAME's last value in the .env file, or nothing.
env_value() { sed -n "s/^$1=//p" "$env_file" 2>/dev/null | tail -1; }
dir="${SECRETS_DIR:-$(env_value SECRETS_DIR)}"
dir="${dir:-$root/secrets}"
[[ "$dir" == /* ]] || dir="$root/$dir" # relative, as Compose reads it: from compose.yaml's directory
SUDO=sudo
[[ "$EUID" -eq 0 ]] && SUDO=""

umask 077
# A new directory is made private; an existing one is never changed (it
# could be any path in .env), only reported if others can look inside.
if [[ ! -d "$dir" ]]; then
  mkdir -p "$dir" && chmod 0700 "$dir" # ours, so ours to set
elif [[ -n "$(find "$dir" -maxdepth 0 -perm /o=rwx)" ]]; then
  echo "WARNING: others can open $dir; consider: chmod 700 $dir" >&2
fi
echo "Secret files go in $dir"

# write_secret NAME PROMPT SILENT: ask for a value unless the file exists.
write_secret() {
  local name="$1" prompt="$2" silent="$3" file="$dir/$1" value
  if [[ -e "$file" ]]; then
    echo "keeping existing $file"
  else
    # read fails when there is no input, e.g. without a terminal.
    local flags=(-p "$prompt: ")
    [[ "$silent" == yes ]] && flags+=(-s)
    if ! IFS= read -r "${flags[@]}" value; then
      echo >&2
      echo "ERROR: no input for $name. Run 'make secrets' in a terminal (not through a tool" >&2
      echo "without one): it asks for your PIA username and password." >&2
      exit 1
    fi
    [[ "$silent" == yes ]] && echo
    [[ -n "$value" ]] || { echo "ERROR: $name cannot be empty" >&2; exit 1; }
    # IFS= keeps leading and trailing spaces, which can be part of a password.
    # The value goes through stdin, so it never appears in a process list.
    printf '%s\n' "$value" | $SUDO tee "$file" >/dev/null
  fi
  $SUDO chown root:root "$file"
  $SUDO chmod 0400 "$file"
}

# qbt-api-key: replace the qBittorrent API key; nothing else.
if [[ "${1:-}" == qbt-api-key ]]; then
  if ! IFS= read -r -s -p "qBittorrent API key (from its WebUI: Options, WebUI, API key): " key; then
    echo >&2
    echo "ERROR: no input. Run 'make qbt-api-key' in a terminal." >&2
    exit 1
  fi
  echo
  key="${key//[[:space:]]/}"
  if [[ ! "$key" =~ ^qbt_[A-Za-z0-9]{8,124}$ ]]; then
    echo "ERROR: that is not a qBittorrent API key (they start with qbt_, then letters and digits)" >&2
    exit 1
  fi
  printf '%s\n' "$key" | $SUDO tee "$dir/qbt_api_key" >/dev/null
  $SUDO chown root:root "$dir/qbt_api_key"
  $SUDO chmod 0400 "$dir/qbt_api_key"
  echo "Saved $dir/qbt_api_key (owned by root, mode 0400). Apply it with:"
  echo "  docker compose up -d --force-recreate"
  exit 0
fi

write_secret pia_username "PIA username (like p1234567)" no
write_secret pia_password "PIA password" yes

# The control API's password lives in .env, because qBittorrent's image takes
# it only from its environment; piavpn reads this copy of it.
password="$(env_value CONTROL_API_PASSWORD)"
password="${password%\"}" password="${password#\"}" # Compose allows quotes
if [[ -n "$password" ]]; then
  if [[ ! "$password" =~ ^[A-Za-z0-9]{12,128}$ ]]; then
    echo "ERROR: CONTROL_API_PASSWORD in $env_file must be 12-128 letters and digits" >&2
    exit 1
  fi
  printf '%s\n' "$password" | $SUDO tee "$dir/control_api_password" >/dev/null
  $SUDO chown root:root "$dir/control_api_password"
  $SUDO chmod 0400 "$dir/control_api_password"
  echo "control_api_password copied from CONTROL_API_PASSWORD in $env_file"
fi
echo "Secrets ready in $dir (owned by root, mode 0400)."
