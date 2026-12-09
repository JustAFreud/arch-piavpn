# arch-piavpn developer tasks. Run `make help` for a list.
#
# Tool versions are pinned here and in .github/workflows so local runs and CI
# behave the same. Update both together (Renovate does this automatically).

SHELL := /bin/bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

BINARY      := bin/piavpn
IMAGE       ?= arch-piavpn:dev
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GO_LDFLAGS  := -s -w -X main.version=$(VERSION)

GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.10.0
GOLICENSES  := github.com/google/go-licenses/v2@v2.0.1
# Licenses compatible with distributing the binary under GPL-3.0.
ALLOWED_LICENSES := MIT,BSD-2-Clause,BSD-3-Clause,Apache-2.0,ISC,MPL-2.0,GPL-3.0
HADOLINT    := docker.io/hadolint/hadolint:v2.16.1@sha256:e34c5043282e5d76212d5aff8e0cf002fb9348d6ccf19bd487b4a4675a16ff6d
FUZZTIME    ?= 30s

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

## ---- Quality and security gates (same checks as CI) -----------------------

.PHONY: check
check: lint test vuln secrets-scan shellcheck docker-lint ## Run every local gate (what CI runs on a pull request)

.PHONY: fmt
fmt: ## Format Go code
	gofmt -w $$(git ls-files '*.go')

.PHONY: lint
lint: ## Static analysis (golangci-lint: gosec, staticcheck, errcheck, revive, gocyclo, ...)
	golangci-lint run ./...

.PHONY: test
test: ## Unit tests with the race detector
	go test -race -count=1 ./...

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
	shellcheck scripts/*.sh

.PHONY: docker-lint
docker-lint: ## Lint the Dockerfile (hadolint)
	@if [ -f Dockerfile ]; then docker run --rm -i $(HADOLINT) < Dockerfile; else echo "no Dockerfile yet"; fi

.PHONY: clean
clean: ## Remove build and test output
	rm -rf bin dist coverage.out coverage.html test/out
