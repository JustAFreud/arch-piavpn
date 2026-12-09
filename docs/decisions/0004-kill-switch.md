# 0004: nftables kill switch with fail-closed policy routing

**Status:** Accepted

## Context
No packet from the namespace may leave outside the tunnel, in any state: starting, connecting,
reconnecting, stopped, misconfigured, or after the control process crashes.

## Decision
Two independent layers, both installed before configuration is even parsed:
1. **Routing:** unmarked traffic uses a table whose only routes are `default dev wg0` and a
   permanent `unreachable default`. Without the tunnel there is no route.
2. **Firewall:** one nftables table (`inet piavpn`), default drop on input, output and forward,
   IPv6 dropped. Exceptions are narrow and keyed on socket marks that only `NET_ADMIN` processes
   can set: WireGuard's own packets to the endpoint, bootstrap API calls to PIA's addresses while
   the tunnel is down, and WebUI replies (connection-marked).

The ruleset is a commented template applied atomically, never with `flush ruleset` (Docker's DNS
rules live in the same namespace). A watchdog re-applies it if it drifts.

## Alternatives considered
- **iptables.** On current distributions it is a compatibility layer over nftables anyway, and
  it needs separate IPv4/IPv6 rule sets.
- **Routes to the LAN for WebUI replies** (`LAN_NETWORK`). Breaks when the LAN overlaps PIA's
  in-tunnel addresses (for example 10.0.0.0/24 and PIA DNS 10.0.0.243) and can leak DNS.
  Connection marking needs no LAN configuration.
- **Owner-UID exceptions for bootstrap traffic.** UIDs are shared across the namespace, so a
  process in the qBittorrent container with the same UID could use the exception.

## Consequences
- Deleting either layer alone still leaks nothing; tests cover both.
- The qBittorrent container must not have `NET_RAW` or `NET_ADMIN`, so it cannot forge marks.
