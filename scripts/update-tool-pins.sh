#!/usr/bin/env bash
# Keeps the SHA-256 pins in tools.env in step with their versions.
#
# Usage:
#   scripts/update-tool-pins.sh          rewrite every *_SHA256 for the current versions
#   scripts/update-tool-pins.sh --check  fail if any pin is wrong (used by CI)
#
# Checksums come from each project's official checksum list for that release
# (go.dev for Go, the release's checksums file on GitHub for the rest).
# Also checks that go.mod and the gitleaks image agree with tools.env.

set -euo pipefail

cd "$(dirname "$0")/.."
TOOLS_FILE="tools.env"
MODE="${1:-write}"
failed=0

# shellcheck source=../tools.env
. "$TOOLS_FILE"

# official_sha TOOL: print the official SHA-256 for the pinned version.
official_sha() {
  local base
  case "$1" in
    GO)
      curl -fsSL 'https://go.dev/dl/?mode=json&include=all' | jq -r --arg v "go${GO_VERSION}" \
        '.[] | select(.version == $v) | .files[]
         | select(.os == "linux" and .arch == "amd64" and .kind == "archive") | .sha256'
      return ;;
    GOLANGCI_LINT)
      base="https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_LINT_VERSION}"
      curl -fsSL "${base}/golangci-lint-${GOLANGCI_LINT_VERSION}-checksums.txt" \
        | awk -v f="golangci-lint-${GOLANGCI_LINT_VERSION}-linux-amd64.tar.gz" '$2 == f { print $1 }' ;;
    GITLEAKS)
      base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
      curl -fsSL "${base}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" \
        | awk -v f="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" '$2 == f { print $1 }' ;;
    TRIVY)
      base="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"
      curl -fsSL "${base}/trivy_${TRIVY_VERSION}_checksums.txt" \
        | awk -v f="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" '$2 == f { print $1 }' ;;
    COSIGN)
      base="https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}"
      curl -fsSL "${base}/cosign_checksums.txt" \
        | awk '$2 == "cosign-linux-amd64" { print $1 }' ;;
  esac
}

for tool in GO GOLANGCI_LINT GITLEAKS TRIVY COSIGN; do
  key="${tool}_SHA256"
  pinned="${!key}"
  official="$(official_sha "$tool")"
  if [[ ! "$official" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: could not find the official checksum for ${tool}" >&2
    failed=1
  elif [[ "$pinned" == "$official" ]]; then
    echo "ok       ${key}"
  elif [[ "$MODE" == "--check" ]]; then
    echo "MISMATCH ${key}: pinned ${pinned}, official ${official}" >&2
    failed=1
  else
    sed -i "s/^${key}=.*/${key}=${official}/" "$TOOLS_FILE"
    echo "updated  ${key}"
  fi
done

# go.mod's go directive must match, or CI (which reads go.mod) would test a different Go.
gomod_version="$(awk '$1 == "go" { print $2 }' go.mod)"
if [[ "$gomod_version" != "$GO_VERSION" ]]; then
  echo "MISMATCH go.mod says go ${gomod_version}, tools.env says ${GO_VERSION}" >&2
  failed=1
fi

# The gitleaks container used in CI must be the same release as the local binary.
if [[ "$GITLEAKS_IMAGE" != *":v${GITLEAKS_VERSION}@"* ]]; then
  echo "MISMATCH GITLEAKS_IMAGE is not v${GITLEAKS_VERSION}" >&2
  failed=1
fi

if [[ "$failed" -ne 0 ]]; then
  echo "Fix: run scripts/update-tool-pins.sh (and update go.mod or GITLEAKS_IMAGE if named above)." >&2
  exit 1
fi
