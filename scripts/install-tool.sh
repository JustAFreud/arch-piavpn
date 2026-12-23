#!/usr/bin/env bash
# Downloads a pinned tool into DIR, after checking it against its SHA-256 in
# tools.env. CI, the release and the setup script all get their tools here.
#
# Usage: scripts/install-tool.sh TOOL DIR
#   TOOL is golangci-lint, gitleaks, trivy or cosign, which become DIR/TOOL;
#   or go, which becomes DIR/go/bin/go.
set -euo pipefail

tool="${1:?usage: scripts/install-tool.sh TOOL DIR}"
dir="${2:?usage: scripts/install-tool.sh TOOL DIR}"
# shellcheck source=../tools.env
. "$(dirname "$0")/../tools.env"

github=https://github.com
case "$tool" in
  golangci-lint)
    name="golangci-lint-${GOLANGCI_LINT_VERSION}-linux-amd64"
    url="$github/golangci/golangci-lint/releases/download/v${GOLANGCI_LINT_VERSION}/${name}.tar.gz"
    sha="$GOLANGCI_LINT_SHA256" unpack=(--strip-components=1 "$name/golangci-lint") ;;
  gitleaks)
    url="$github/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
    sha="$GITLEAKS_SHA256" unpack=(gitleaks) ;;
  trivy)
    url="$github/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
    sha="$TRIVY_SHA256" unpack=(trivy) ;;
  cosign)
    url="$github/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-amd64"
    sha="$COSIGN_SHA256" unpack=() ;;
  go)
    url="https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
    sha="$GO_SHA256" unpack=(go) ;;
  *)
    echo "unknown tool $tool" >&2
    exit 2 ;;
esac

file="$(mktemp)"
trap 'rm -f "$file"' EXIT
curl -fsSL --retry 3 -o "$file" "$url"
echo "$sha  $file" | sha256sum --check --quiet - ||
  { echo "checksum mismatch for $url (download corrupted or tampered with)" >&2; exit 1; }
if [[ "$tool" == cosign ]]; then
  install -m 0755 "$file" "$dir/cosign" # published as a bare binary
else
  tar -C "$dir" -xzf "$file" "${unpack[@]}"
fi
