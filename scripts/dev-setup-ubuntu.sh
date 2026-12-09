#!/usr/bin/env bash
# Prepares an Ubuntu 26.04 LTS (x86_64) machine for arch-piavpn development.
# Ubuntu 24.04 also works.
#
# Installs: Docker Engine (+ buildx, compose), Go, golangci-lint, gitleaks,
# trivy, cosign, gh, pre-commit, and the networking tools the tests use.
# Loads the WireGuard kernel module now and on every boot.
#
# Usage:  scripts/dev-setup-ubuntu.sh        (run as your normal user; uses sudo)
#
# Safe to re-run: each step skips itself when it is already done.
# Every downloaded binary is checked against a pinned SHA-256 before install.
# Keep the versions below in step with the Makefile and .github/workflows.

set -euo pipefail

# ---- Pinned tool versions ---------------------------------------------------

GO_VERSION="1.27.4"
GO_SHA256="7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840"

GOLANGCI_LINT_VERSION="2.15.0"
GOLANGCI_LINT_SHA256="9b7fe6a6bf6334b98decf8d86b11415ea7889afdabdd1959fdce23af2a9ebcea"

GITLEAKS_VERSION="8.30.1"
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"

TRIVY_VERSION="0.77.0"
TRIVY_SHA256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"

COSIGN_VERSION="3.1.3"
COSIGN_SHA256="4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71"

# ---- Helpers ----------------------------------------------------------------

log()  { printf '\n==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# A scratch directory for downloads, removed when the script exits.
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

# download URL SHA256 DEST: fetch a file and refuse it if the checksum differs.
download() {
  local url="$1" sha="$2" dest="$3"
  curl -fsSL --retry 3 -o "$dest" "$url"
  echo "${sha}  ${dest}" | sha256sum --check --quiet - \
    || die "checksum mismatch for ${url} (download corrupted or tampered with)"
}

# has_version BINARY VERSION ARGS...: true if BINARY exists and its version
# output mentions VERSION. Used to skip tools that are already installed.
has_version() {
  local bin="$1" version="$2" out
  shift 2
  command -v "$bin" >/dev/null 2>&1 || return 1
  out="$("$bin" "$@" 2>&1)" || return 1
  [[ "$out" == *"$version"* ]]
}

# set_apt_source FILE LINE: write an apt source, replacing whatever is there.
# Ubuntu release upgrades disable third-party sources (and Docker's names the
# release), so they are rewritten on every run, not only on first install.
set_apt_source() {
  local file="$1" line="$2"
  echo "$line" | sudo tee "/etc/apt/sources.list.d/${file}" >/dev/null
}

# ---- Steps ------------------------------------------------------------------

check_platform() {
  log "Checking platform"
  [[ "$(uname -m)" == "x86_64" ]] || die "x86_64 is required (found $(uname -m))"
  # shellcheck source=/dev/null
  . /etc/os-release
  if [[ "${ID:-}" != "ubuntu" ]]; then
    die "this script targets Ubuntu (found ${ID:-unknown})"
  fi
  case "${VERSION_ID:-}" in
    26.04|24.04) ;;
    *) warn "tested on Ubuntu 26.04 and 24.04; found ${VERSION_ID:-unknown}, continuing anyway" ;;
  esac
  [[ "$EUID" -ne 0 ]] || die "run as your normal user, not root (sudo is used where needed)"
  # "sudo true", not "sudo -v": -v demands a password whenever any matching
  # sudoers rule requires one, even if a NOPASSWD rule also matches.
  sudo true || die "this user needs sudo rights"
}

install_apt_packages() {
  log "Installing base packages (apt)"
  sudo apt-get update -qq
  # build-essential: gcc is needed by 'go test -race'.
  # tcpdump/nftables/wireguard-tools/iproute2/dnsutils: leak and network tests.
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    build-essential ca-certificates curl git gnupg jq make rsync \
    tcpdump nftables wireguard-tools iproute2 dnsutils \
    shellcheck pre-commit
}

install_docker() {
  log "Installing Docker Engine from Docker's apt repository"
  # Ubuntu's own docker.io package lags behind; the project needs Engine 25+
  # and Compose 2.20+. apt-get install is a no-op for packages already present.
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck source=/dev/null
  . /etc/os-release
  set_apt_source docker.list \
    "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable"
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  sudo systemctl enable --now docker.service

  # Docker group membership is root-equivalent. Acceptable on a dedicated
  # development VM; it lets tests run without sudo.
  if ! id -nG "$USER" | grep -qw docker; then
    sudo usermod -aG docker "$USER"
    NEED_RELOGIN=1
  fi
}

install_gh() {
  log "Installing GitHub CLI from GitHub's apt repository"
  sudo install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
    | sudo tee /etc/apt/keyrings/githubcli-archive-keyring.gpg >/dev/null
  sudo chmod a+r /etc/apt/keyrings/githubcli-archive-keyring.gpg
  set_apt_source github-cli.list \
    "deb [arch=amd64 signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main"
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gh
}

install_go() {
  if has_version /usr/local/go/bin/go "go${GO_VERSION}" version; then
    log "Go ${GO_VERSION} already installed"
  else
    log "Installing Go ${GO_VERSION}"
    local archive="$WORKDIR/go.tar.gz"
    download "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" "$GO_SHA256" "$archive"
    sudo rm -rf /usr/local/go
    sudo tar -C /usr/local -xzf "$archive"
  fi
  # Put Go and 'go install'ed tools on PATH for every login shell.
  # shellcheck disable=SC2016 # $PATH and $HOME must expand at login, not here
  echo 'export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"' \
    | sudo tee /etc/profile.d/golang.sh >/dev/null
  export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"
}

install_golangci_lint() {
  if has_version golangci-lint "$GOLANGCI_LINT_VERSION" --version; then
    log "golangci-lint ${GOLANGCI_LINT_VERSION} already installed"
    return
  fi
  log "Installing golangci-lint ${GOLANGCI_LINT_VERSION}"
  local name="golangci-lint-${GOLANGCI_LINT_VERSION}-linux-amd64"
  download "https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_LINT_VERSION}/${name}.tar.gz" \
    "$GOLANGCI_LINT_SHA256" "$WORKDIR/golangci-lint.tar.gz"
  tar -C "$WORKDIR" -xzf "$WORKDIR/golangci-lint.tar.gz"
  sudo install -m 0755 "$WORKDIR/${name}/golangci-lint" /usr/local/bin/golangci-lint
}

install_gitleaks() {
  if has_version gitleaks "$GITLEAKS_VERSION" version; then
    log "gitleaks ${GITLEAKS_VERSION} already installed"
    return
  fi
  log "Installing gitleaks ${GITLEAKS_VERSION}"
  download "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    "$GITLEAKS_SHA256" "$WORKDIR/gitleaks.tar.gz"
  mkdir -p "$WORKDIR/gitleaks" && tar -C "$WORKDIR/gitleaks" -xzf "$WORKDIR/gitleaks.tar.gz"
  sudo install -m 0755 "$WORKDIR/gitleaks/gitleaks" /usr/local/bin/gitleaks
}

install_trivy() {
  if has_version trivy "$TRIVY_VERSION" --version; then
    log "trivy ${TRIVY_VERSION} already installed"
    return
  fi
  log "Installing trivy ${TRIVY_VERSION}"
  download "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
    "$TRIVY_SHA256" "$WORKDIR/trivy.tar.gz"
  mkdir -p "$WORKDIR/trivy" && tar -C "$WORKDIR/trivy" -xzf "$WORKDIR/trivy.tar.gz"
  sudo install -m 0755 "$WORKDIR/trivy/trivy" /usr/local/bin/trivy
}

install_cosign() {
  if has_version cosign "v${COSIGN_VERSION}" version; then
    log "cosign ${COSIGN_VERSION} already installed"
    return
  fi
  log "Installing cosign ${COSIGN_VERSION}"
  download "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-amd64" \
    "$COSIGN_SHA256" "$WORKDIR/cosign"
  sudo install -m 0755 "$WORKDIR/cosign" /usr/local/bin/cosign
}

load_wireguard() {
  log "Loading the WireGuard kernel module (now and at boot)"
  # The containers share the host kernel, so the module must exist on the host.
  sudo modprobe wireguard || die "WireGuard kernel module not available on this kernel"
  echo wireguard | sudo tee /etc/modules-load.d/wireguard.conf >/dev/null
}

verify() {
  log "Verifying installation"
  local failed=0
  check() { # NAME COMMAND...: print the first line of COMMAND's output
    local name="$1" out
    shift
    if out="$("$@" 2>&1)"; then
      printf '  %-15s %s\n' "$name" "${out%%$'\n'*}"
    else
      printf '  %-15s MISSING OR BROKEN\n' "$name"
      failed=1
    fi
  }
  check go             /usr/local/go/bin/go version
  check gcc            gcc --version
  check docker         sudo docker version --format 'engine {{.Server.Version}}'
  check compose        docker compose version
  check buildx         docker buildx version
  check golangci-lint  golangci-lint --version
  check gitleaks       gitleaks version
  check trivy          trivy --version
  check cosign         bash -c 'cosign version 2>&1 | grep GitVersion' 
  check gh             gh --version
  check pre-commit     pre-commit --version
  check nft            nft --version
  check wireguard      bash -c 'lsmod | grep -m1 ^wireguard'
  [[ "$failed" -eq 0 ]] || die "some tools are missing; see above"
}

main() {
  NEED_RELOGIN=0
  check_platform
  install_apt_packages
  install_docker
  install_gh
  install_go
  install_golangci_lint
  install_gitleaks
  install_trivy
  install_cosign
  load_wireguard
  verify

  log "Done"
  if [[ "$NEED_RELOGIN" -eq 1 ]]; then
    echo "You were added to the 'docker' group: log out and back in (or run 'newgrp docker')."
  fi
  echo "Next: 'gh auth login', then in the repository run 'pre-commit install' and 'make check'."
}

main "$@"
