# arch-piavpn developer tasks. Run `make help` for a list.
#
# Tool versions come from tools.env, shared with CI and the setup script, so
# local runs and CI behave the same.

SHELL := /bin/bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

include tools.env

BINARY      := bin/piavpn
IMAGE       ?= arch-piavpn:dev
TEST_IMAGE  ?= arch-piavpn:test-fakepia
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GO_LDFLAGS  := -s -w -X main.version=$(VERSION)

GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
GOLICENSES  := github.com/google/go-licenses/v2@$(GOLICENSES_VERSION)
# Licenses compatible with distributing the binary under GPL-3.0.
ALLOWED_LICENSES := MIT,BSD-2-Clause,BSD-3-Clause,Apache-2.0,ISC,MPL-2.0,GPL-3.0
FUZZTIME    ?= 30s
SOAK_DURATION ?= 30m

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-16s %s\n", $$1, $$2}'

## ---- Build ---------------------------------------------------------------

.PHONY: build
build: ## Build the piavpn binary into bin/
	CGO_ENABLED=0 go build -trimpath -ldflags '$(GO_LDFLAGS)' -o $(BINARY) ./cmd/piavpn

.PHONY: image
image: ## Build the container image (IMAGE=arch-piavpn:dev)
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

.PHONY: test-image
test-image: ## Build the test image, which trusts the fake PIA instead of PIA (never publish it)
	docker build --build-arg VERSION=$(VERSION) --build-arg BUILD_TAGS=fakepia -t $(TEST_IMAGE) .

.PHONY: integration
integration: image ## Integration tests on the real kernel, in privileged throwaway containers
	test/integration/run.sh $(IMAGE)

.PHONY: hardening
hardening: test-image ## Start the stack (on fakepia) and check the running containers' isolation (needs sudo)
	test/hardening/run.sh $(TEST_IMAGE)

.PHONY: live
live: ## Checks against PIA's real servers, without credentials (server list signature, pinned CA)
	go test -tags live -count=1 -v -run Live ./internal/pia

.PHONY: upgrade
upgrade: test-image ## Upgrade from the published release (its code, as a test build) to this code, and roll back (needs sudo)
	test/upgrade/run.sh $(TEST_IMAGE)

.PHONY: soak
soak: test-image ## Random faults for SOAK_DURATION (default 30m): no leak, every recovery, bounded memory (needs sudo, tcpdump, tc)
	test/soak/run.sh $(TEST_IMAGE) $(SOAK_DURATION)

.PHONY: leak
leak: test-image ## Leak matrix: probe every state of the gateway and capture what leaves (needs sudo, tcpdump)
	test/leak/run.sh $(TEST_IMAGE)

.PHONY: e2e
e2e: test-image ## End-to-end: connect, fail over and recover against the fake PIA (needs sudo)
	test/e2e/run.sh $(TEST_IMAGE)

.PHONY: e2e-qbittorrent
e2e-qbittorrent: test-image ## End-to-end with the real qBittorrent image: it takes and follows the forwarded port (needs sudo)
	test/e2e/qbittorrent.sh $(TEST_IMAGE)

.PHONY: secrets
secrets: ## Create the PIA secret files (root-owned, mode 0400), and copy the control API password from .env
	scripts/make-secrets.sh

## ---- Quality and security gates (same checks as CI) -----------------------

.PHONY: check
check: lint unused-code test vuln secrets-scan shellcheck docker-lint tool-pins renovate-check threat-check ## Run every gate that starts no test stack (CI also runs the suites)

.PHONY: fmt
fmt: ## Format Go code
	gofmt -w $$(git ls-files '*.go')

.PHONY: lint
lint: ## Static analysis (golangci-lint: gosec, staticcheck, errcheck, revive, gocyclo, ...)
	golangci-lint run ./...

.PHONY: unused-code
unused-code: ## Check that every Go function has a use (deadcode)
	scripts/unused-code.sh

.PHONY: test
test: ## Unit tests with the race detector, then the coverage floor for security-critical packages
	scripts/coverage-gate.sh

.PHONY: cover
cover: ## Unit tests with a coverage report (coverage.html)
	go test -count=1 -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	go tool cover -func=coverage.out | tail -1

.PHONY: fuzz
fuzz: ## Run every fuzz target for FUZZTIME each (default 30s)
	@for pkg in $$(go list ./...); do \
	  for target in $$(go test -list '^Fuzz' "$$pkg" | grep '^Fuzz' || true); do \
	    echo "==> $$pkg $$target"; \
	    go test -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZTIME) "$$pkg"; \
	  done; \
	done

.PHONY: vuln
vuln: ## Report known vulnerabilities reachable from our code (govulncheck)
	go run $(GOVULNCHECK) ./...

.PHONY: licenses
licenses: ## Check every dependency's license is GPL-3.0 compatible (go-licenses)
	go run $(GOLICENSES) check ./... --allowed_licenses=$(ALLOWED_LICENSES)

.PHONY: secrets-scan
secrets-scan: ## Scan the working tree and git history for committed secrets (gitleaks)
	gitleaks git --redact --no-banner .
	gitleaks dir --redact --no-banner .

.PHONY: shellcheck
shellcheck: ## Lint shell scripts (shellcheck)
	shellcheck scripts/*.sh test/*/*.sh

.PHONY: docker-lint
docker-lint: ## Lint the Dockerfile (hadolint), and check that it names no build frontend
	scripts/dockerfile-check.sh

.PHONY: threat-check
threat-check: ## Check every threat in docs/security.md links to tests that exist
	scripts/threat-check.sh

.PHONY: tool-pins
tool-pins: ## Check tools.env SHA-256 pins match the official release checksums
	scripts/update-tool-pins.sh --check

.PHONY: renovate-check
renovate-check: ## Check Renovate never automerges what builds or signs the release
	scripts/renovate-check.sh

.PHONY: clean
clean: ## Remove build and test output
	rm -rf bin coverage.out coverage.html
