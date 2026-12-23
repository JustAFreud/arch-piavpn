# 0007: Security gates from the first commit

**Status:** Accepted

**Update (2026-12):** CI also fails on a Go function that has no use (`scripts/unused-code.sh`),
so leftovers cannot build up.

**Update (2026-12):** tool versions are now pinned in one file, `tools.env`, which the setup
script, the Makefile and the workflows read.

## Context
A VPN gateway's failures are silent: a leak does not break anything visible. Problems must be
found before release, and outside changes (new CVEs, PIA API changes) before users notice.

## Decision
From the first commit, every change must pass: golangci-lint (including gosec), race-enabled
tests, fuzz smoke tests, govulncheck, gitleaks, shellcheck, hadolint, Trivy configuration scan,
license checks, dependency review, zizmor for workflow security, and CodeQL. GitHub Actions are
pinned to commit SHAs with least-privilege permissions. Later milestones add the leak matrix,
fault injection, a threat model with threat-to-test traceability, and nightly scans and canaries.

**Scheduled checks** (`nightly.yml`) look at what changes without a commit: new
vulnerabilities, PIA's servers, the newest qBittorrent image, and the published image itself.
They report through issues, one per check, opened, updated and closed by a separate job: it is
the only job that can write issues, so the jobs that run fuzzed inputs and upstream images hold
read-only tokens.

## Consequences
- More CI time per change; failures surface early, when they are cheap to fix.
- Tool versions are pinned in the setup script, Makefile and workflows, and must be kept in step.
