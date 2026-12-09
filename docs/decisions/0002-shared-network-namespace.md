# 0002: qBittorrent shares the VPN container's network namespace

**Status:** Accepted

## Context
qBittorrent must reach the internet only through the tunnel. Two models exist: the client joins
the VPN container's network namespace, or the VPN container acts as a routed gateway for a client
with its own network stack.

## Decision
The qbittorrent service uses `network_mode: service:vpn`. The WebUI port is published on the vpn
service. The VPN container never exits because of tunnel problems; it reconnects internally.

## Alternatives considered
- **Routed gateway** (macvlan/ipvlan, or `NET_ADMIN` on the client to change its default route).
  More moving parts and more ways to leak: a second network with a default route, IPv6, Docker's
  embedded DNS. Giving the client `NET_ADMIN` would let a compromised client reroute itself.

## Consequences
- Fails closed by construction: qBittorrent has no network path except what the VPN container
  allows, and needs no extra privileges.
- qBittorrent can bind to `wg0` and reach the control API on `127.0.0.1`.
- If the VPN container is restarted or recreated outside Compose, qBittorrent keeps a dead
  namespace until it is restarted too. Mitigations: `depends_on … restart: true`, a watchdog
  parent process so the container never exits on errors, and upgrade guidance (no Watchtower).
- DNS can only be configured on the vpn service (Docker rejects `dns:` with `network_mode`).
