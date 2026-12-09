# 0001: Go, as a single static binary

**Status:** Accepted

## Context
The gateway is a long-running service. It runs a state machine with timers, retries and backoff,
serves a local HTTP API, validates untrusted JSON from the PIA API, configures WireGuard and
routing, and forwards DNS. It must stay up for months without attention and be changeable by an
ordinary engineer.

## Decision
Write it in Go, as one statically linked binary (`piavpn`) with subcommands. Build it with Arch
Linux's Go package in a multi-stage Dockerfile; the runtime image is the Arch base plus `nftables`
and `wireguard-tools`. Keep dependencies few and widely used: `wgctrl`, `vishvananda/netlink`,
`golang.org/x/sys`, `golang.org/x/net`.

## Alternatives considered
- **Bash with curl and jq.** Easy to read and patch, but the HTTP API would be socat feeding a
  shell parser, error handling is fragile, and testing needs heavy mocking.
- **Python.** Readable and testable, but adds about 50 MB of runtime and a larger attack surface.

## Consequences
- Memory safety and a standard-library HTTP server and JSON decoder make parsing untrusted input
  in the privileged process acceptable.
- Real unit tests, race detection and native fuzzing are available.
- Changing behaviour needs a rebuild; the code style is kept deliberately plain to compensate.
