# 0005: Built-in DNS forwarder using DNS-over-HTTPS

**Status:** Accepted

## Context
All DNS from the namespace must go through the tunnel, to a resolver the operator chooses.
Since Docker 28, a container on a user-defined network without explicit `dns:` has its queries
forwarded from the host's namespace, outside any kill switch.

## Decision
`piavpn` runs a forwarder on `127.0.0.1:53`; the vpn service sets `dns: [127.0.0.1]`, and an
nftables rule redirects every other port-53 packet to it, including those for Docker's resolver
(`127.0.0.11`), whose own port nothing in the namespace may reach. Both are needed: the setting
keeps Docker's resolver inside the namespace should the firewall be missing, and the rule keeps
DNS on the forwarder should the setting be missing. piavpn warns without the setting. Upstream is DNS-over-HTTPS to fixed IPs
(Quad9 by default; Cloudflare, Mullvad, custom, plain-through-tunnel and PIA's DNS are options).
When the tunnel is down it answers SERVFAIL immediately and never falls back to plaintext.

## Alternatives considered
- **unbound.** Mature, validates DNSSEC, but adds packages and a second daemon written in C that
  would need extra capabilities to drop privileges.
- **dnscrypt-proxy.** Memory-safe, but a large separate daemon whose defaults include plaintext
  bootstrap resolvers.
- **Plain `dns:` to a public resolver.** Simple, but queries are readable after the tunnel exit.

## Consequences
- One binary knows tunnel state and DNS state together.
- No local DNSSEC validation; it relies on a validating upstream over an authenticated channel.
  With `plain` or `pia`, the channel is the tunnel to PIA's server only; past it, answers are as
  trustworthy as plain DNS.
- Queries are rebuilt, not passed on, so client EDNS options (such as a client subnet) never
  leave. The DNSSEC flags are kept.
- Several upstream addresses are tried with overlap (the next after a second of silence), so one
  address blocked on the way does not stop DNS.
- The forwarder is security-sensitive code: fuzzed, and covered by the leak tests.

## Update (2026-12): Docker's resolver

A security review found that the redirect left loopback destinations alone, so queries to
Docker's resolver (`127.0.0.11`) reached it. With `dns: [127.0.0.1]` that is harmless: it
forwards to the forwarder. Without the setting, on a host whose own resolver is on loopback
(systemd-resolved), Docker forwards them from the host's network namespace, outside every rule
here, and nothing reported it. Now the redirect sends queries for `127.0.0.11:53` to the
forwarder too (it runs before Docker's own redirect of that address), the output chain drops
anything else sent to `127.0.0.11`, and the setup checks warn, with the fix, when
`/etc/resolv.conf` does not end at the forwarder. Docker's resolver serves nothing in this
namespace: container names are of no use where nothing may reach the Docker network.

The check is a warning, not an error that stops startup: every container sharing the namespace
shares its `/etc/resolv.conf` and can rewrite it, and Docker then keeps the edited file across
restarts. Stopping on it would let any of them keep the tunnel down. With the redirect, the
setting only matters when the firewall is missing, which the health check already reports.
