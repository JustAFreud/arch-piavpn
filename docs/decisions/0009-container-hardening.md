# 0009: Container hardening and running as root

**Status:** Accepted

## Context
The vpn container manages its own firewall, routes and WireGuard interface, which needs the
`NET_ADMIN` capability. Scanners recommend a non-root `USER` (Trivy DS-0002).

## Decision
- The vpn container runs as **root holding only `NET_ADMIN`**: `cap_drop: [ALL]`,
  `cap_add: [NET_ADMIN]`, `no-new-privileges`, a read-only root filesystem, Docker's default
  seccomp profile, and tmpfs for `/run` and `/tmp`.
- Credentials are **files** owned by root with mode 0400 (Compose secrets), never environment
  variables. Without `CAP_DAC_OVERRIDE`, the container's root can read only files root owns.
- The qBittorrent container has no `NET_ADMIN`, drops `NET_RAW`, and publishes no ports.
- CI asserts all of this on the **running** containers (`test/hardening/run.sh`), so a change
  that weakens isolation fails the build.
- Unused binaries with their own runtimes (`captree`, written in Go) are removed from the image.

## Alternatives considered
- **Non-root user with `cap_add`.** Docker grants added capabilities only to root; a non-root
  process starts with none effective.
- **File capabilities on the binary (`setcap`).** Blocked by `no-new-privileges`, which is worth
  more than the change of user ID.
- **Start as root and switch to a non-root user, keeping `NET_ADMIN`.** Needs `SETUID` and
  `SETGID` on top, which is more privilege, not less, and adds subtle startup code.

## Consequences
- Trivy DS-0002 is suppressed in `.trivyignore`, with this ADR as the reason.
- A kernel exploit from inside the container would start as uid 0 without capabilities. Hosts
  that want more can enable Docker user-namespace remapping, which works with this setup.
