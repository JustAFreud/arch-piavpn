# 0007: Security gates from the first commit

**Status:** Accepted

## Context
A VPN gateway's failures are silent: a leak does not break anything visible. Problems must be
found before release, and outside changes (new CVEs, PIA API changes) before users notice.

## Decision
From the first commit, every change must pass: golangci-lint (including gosec), race-enabled
tests, fuzz smoke tests, govulncheck, gitleaks, shellcheck, hadolint, Trivy configuration scan,
license checks, dependency review, zizmor for workflow security, and CodeQL. GitHub Actions are
pinned to commit SHAs with least-privilege permissions. Later milestones add the leak matrix,
fault injection, a threat model with threat-to-test traceability, and nightly scans and canaries.

## Consequences
- More CI time per change; failures surface early, when they are cheap to fix.
- Tool versions are pinned in the setup script, Makefile and workflows, and must be kept in step.
