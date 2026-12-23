# 0006: Signed Arch base image, pinned package snapshot

**Status:** Accepted; the weekly release rebuild was replaced by weekly base image updates (0010)

## Context
The image must be built on Arch Linux, rebuild regularly for security fixes, and be reproducible
and verifiable.

## Decision
Use `ghcr.io/archlinux/archlinux:base`, pinned by tag and digest. That registry's images are
cosign-signed and updated daily; CI verifies the signature before building. Pin pacman to an
`archive.archlinux.org` snapshot date on or after the base image's date. Renovate proposes base
updates; a weekly release rebuild picks up fixes.

## Alternatives considered
- **Docker Hub `archlinux` library image.** Weekly updates and not signed.
- **Unpinned `pacman -Syu` against live mirrors.** Always current, but two builds of the same commit
  can differ.

## Consequences
- x86_64 only (the official image has no ARM build).
- Rollback is by date tag (`YYYYMMDD`).
