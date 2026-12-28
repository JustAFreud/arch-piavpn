# Base: Arch Linux's official image on GHCR, signed by Arch's own CI with
# cosign. CI verifies the signature before every build (see
# .github/workflows/ci.yml); Renovate updates the tag and digest together.
ARG BASE_IMAGE=ghcr.io/archlinux/archlinux:base-20261227.0.654923@sha256:bd371c09f3bdac91bf47ce7dc375fd5fb4e58e6805dc00f535412ad15ae09d9b

# ---- arch: the base, with pacman pinned to the archive snapshot of the base
# image's own date. Builds are then repeatable, and packages always match the
# base (Arch does not support mixing package dates).
#
# The archive sometimes times out for a few minutes, so each pacman download
# below is tried three times, 30 s and then 90 s apart, before the build fails.
FROM ${BASE_IMAGE} AS arch
ARG BASE_IMAGE
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# $repo and $arch are pacman's own variables, written literally on purpose.
# hadolint ignore=SC2016
RUN set -eu; \
    snapshot="$(printf '%s' "$BASE_IMAGE" | sed -nE 's#.*:base-([0-9]{4})([0-9]{2})([0-9]{2})\..*#\1/\2/\3#p')"; \
    test -n "$snapshot" || { echo "BASE_IMAGE tag must look like base-YYYYMMDD.N.N" >&2; exit 1; }; \
    printf 'Server = https://archive.archlinux.org/repos/%s/$repo/os/$arch\n' "$snapshot" > /etc/pacman.d/mirrorlist; \
    for wait in 30 90 0; do \
      pacman -Syu --noconfirm && break; \
      [ "$wait" != 0 ] || exit 1; echo "pacman failed; retrying in ${wait}s" >&2; sleep "$wait"; \
    done

# ---- build: a static Go binary, built with Arch's Go toolchain.
FROM arch AS build
RUN for wait in 30 90 0; do \
      pacman -S --noconfirm --needed go && break; \
      [ "$wait" != 0 ] || exit 1; echo "pacman failed; retrying in ${wait}s" >&2; sleep "$wait"; \
    done
WORKDIR /src
# GOTOOLCHAIN=local: never download a different Go; fail if Arch's is too old.
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY assets ./assets
COPY test/fakepia ./test/fakepia
ARG VERSION=dev
# BUILD_TAGS=fakepia makes a test image for the end-to-end tests: piavpn then
# trusts the fake PIA, and the fake itself is included. Never published.
ARG BUILD_TAGS=""
RUN go build -buildvcs=false -tags "${BUILD_TAGS}" -ldflags "-s -w -X main.version=${VERSION}" -o /out/piavpn ./cmd/piavpn \
 && if [ "${BUILD_TAGS}" = fakepia ]; then go build -buildvcs=false -tags fakepia -o /out/fakepia ./test/fakepia/cmd/fakepia; fi

# ---- runtime: the base plus nft, which piavpn runs, and wg, which piavpn does
# not run: it is there for the tests and for a user's "wg show".
FROM arch
# captree (from libcap) is a Go diagnostic tool Arch builds with whatever Go
# was current at the time; it is unused here, and removing it keeps its
# stale Go runtime out of the image's vulnerability surface.
RUN for wait in 30 90 0; do \
      pacman -S --noconfirm --needed nftables wireguard-tools && break; \
      [ "$wait" != 0 ] || exit 1; echo "pacman failed; retrying in ${wait}s" >&2; sleep "$wait"; \
    done \
 && pacman -Scc --noconfirm \
 && rm -rf /var/lib/pacman/sync/* /var/cache/pacman/pkg/* /usr/bin/captree
COPY --from=build /out/ /usr/local/bin/

LABEL org.opencontainers.image.title="arch-piavpn" \
      org.opencontainers.image.description="PIA WireGuard VPN gateway with kill switch and port forwarding for qBittorrent" \
      org.opencontainers.image.source="https://github.com/JustAFreud/arch-piavpn" \
      org.opencontainers.image.licenses="GPL-3.0-only"

# Holds the server list, PIA's addresses and the port-forward lease across restarts.
VOLUME /state

# start-interval lets qBittorrent start as soon as the gateway is ready.
HEALTHCHECK --interval=30s --timeout=10s --start-period=2m --start-interval=2s --retries=3 \
  CMD ["/usr/local/bin/piavpn", "health"]

# Runs as root: managing the firewall and routes needs NET_ADMIN, and file
# capabilities for a non-root user are blocked by no-new-privileges. compose
# drops every other capability. See docs/decisions/0009-container-hardening.md.
ENTRYPOINT ["/usr/local/bin/piavpn"]
CMD ["run"]
