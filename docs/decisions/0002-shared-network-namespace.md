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
- qBittorrent must restart whenever the VPN container does, or it keeps the old namespace: its
  firewall still holds, so nothing leaks, but it has no `eth0`. Tested (`test/e2e/qbittorrent.sh`):
  - `docker compose up -d` for the project (a changed setting or image) recreates qBittorrent
    with the VPN container;
  - `docker compose restart vpn` restarts it (`depends_on … restart: true`);
  - `docker restart`, Docker's restart policy, `docker compose up -d --force-recreate vpn` and
    Watchtower do not.

  Mitigations: piavpn does not exit on errors (a watchdog parent process, and recovery inside
  the container rather than a restart), unless it cannot close the network (ADR 0004),
  instructions that only ever recreate both services, no
  Watchtower, and a documented fix for a lone restart (`docker compose up -d --force-recreate
  qbittorrent`).
- After a host reboot, Docker starts the VPN container and every container in its network
  together. Each joins the new namespace, but none waits for the VPN container to be healthy:
  Docker does not apply `depends_on` then. So qBittorrent waits by itself: its `command` in
  `compose.yaml` starts the image only once piavpn's control API answers, which it does after the
  network is closed. The README asks the same of containers a user adds.

  For a container that does not wait, nothing orders piavpn's kill switch before its first
  packet, so the protection is a race, which piavpn wins by closing the network as its first
  action. The routing layer goes in first and needs no `nft`, so traffic is refused even before
  the firewall is in.

  The nightly reboot test (`test/reboot/run.sh`) checks this. It restarts the Docker daemon 5
  times, with containers that do not wait: they send, and try to take piavpn's ports, from their
  first instant. On GitHub's runners, over ten restarts, the routing was in 124–168 ms after
  piavpn's container started and the firewall about 40 ms later. A container's first send came
  87–128 ms after the routing; it was refused, and nothing was seen outside the tunnel.
  qBittorrent, which waits, started 83–95 ms after the network was closed.

  With the close delayed by 100 ms the test fails: the first send was accepted, and traffic seen
  outside the tunnel, in 8 of 10 rounds over two runs. A busy host slows both sides alike, but a
  CPU limit on the vpn service slows only piavpn: with 0.05 of a CPU it lost the race in 2 of 8
  restarts. So the setup checks warn about a limit below one CPU.
- DNS can only be configured on the vpn service (Docker rejects `dns:` with `network_mode`).
