# Architecture decision records

Each file records one significant decision: the context, what was decided, the alternatives that
were considered, and the consequences. When a decision changes, add a new record that supersedes
the old one rather than rewriting history. When the decision stands, but how it is carried out
changes, add a dated **Update** to its record.

Format: `NNNN-short-title.md`, with sections **Status**, **Context**, **Decision**,
**Alternatives considered**, **Consequences**.

| # | Decision | Status |
|---|---|---|
| 0001 | [Go, as a single static binary](0001-go-single-binary.md) | Accepted |
| 0002 | [qBittorrent shares the VPN container's network namespace](0002-shared-network-namespace.md) | Accepted |
| 0003 | [gluetun-compatible control API, optional direct push](0003-port-sync-api.md) | Accepted |
| 0004 | [nftables kill switch with fail-closed policy routing](0004-kill-switch.md) | Accepted |
| 0005 | [Built-in DNS forwarder using DNS-over-HTTPS](0005-dns-forwarder.md) | Accepted |
| 0006 | [Signed Arch base image, pinned package snapshot](0006-base-image.md) | Accepted |
| 0007 | [Security gates from the first commit](0007-security-gates.md) | Accepted |
| 0008 | [Ubuntu 26.04 for development and CI, plus a kernel matrix](0008-development-and-ci-platform.md) | Accepted |
| 0009 | [Container hardening and running as root](0009-container-hardening.md) | Accepted |
| 0010 | [Signed releases from main, gated again on the pushed image](0010-release-pipeline.md) | Accepted |
| 0011 | [Upgrades and rollbacks are tested on every change](0011-upgrade-gate.md) | Accepted |
