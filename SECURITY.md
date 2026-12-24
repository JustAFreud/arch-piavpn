# Security policy

arch-piavpn is a network security component: its job is to make sure that traffic from the
containers behind it leaves only through the VPN tunnel. A leak, kill-switch bypass, credential
exposure or supply-chain weakness is treated as a security vulnerability.

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on this repository.
Do not open a public issue for security problems.

Please include:
- what you found and its impact (for example: which traffic leaks, and in which state);
- steps to reproduce, the image tag or commit, and the Docker version;
- any logs, with credentials and tokens removed.

## What to expect

| Severity | Target time to a fixed release |
|---|---|
| Critical (for example, a leak of the real IP or of credentials) | 48 hours |
| High | 7 days |
| Medium / Low | next scheduled release |

You will get an acknowledgement within 3 days. Fixed issues that affect users are published as
GitHub security advisories.

## Supported versions

Only the latest release (the `latest` tag, and the newest `YYYYMMDD` tag) receives security fixes.
Releases are signed; check one with `scripts/verify-release.sh` (see the README, "Verifying the
image").
Upgrade with `docker compose pull && docker compose up -d`. If `VPN_IMAGE` in `.env` names a
digest or a date tag, first put the new release's line there (`scripts/verify-release.sh` prints
it): Compose would otherwise keep the old image.

## How the project looks for vulnerabilities

Every change must pass static analysis (including gosec and CodeQL), known-vulnerability checks
(govulncheck, Trivy), secret scanning, fuzz tests and an automated leak test before it can be
merged. Published images are re-scanned nightly. See `docs/security.md` for the threat model.
