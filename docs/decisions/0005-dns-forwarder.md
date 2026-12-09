# 0005: Built-in DNS forwarder using DNS-over-HTTPS

**Status:** Accepted

## Context
All DNS from the namespace must go through the tunnel, to a resolver the operator chooses.
Since Docker 28, a container on a user-defined network without explicit `dns:` has its queries
forwarded from the host's namespace, outside any kill switch.

## Decision
`piavpn` runs a forwarder on `127.0.0.1:53`; the vpn service sets `dns: [127.0.0.1]`, and an
nftables rule redirects every other port-53 packet to it. Upstream is DNS-over-HTTPS to fixed IPs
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
- The forwarder is security-sensitive code: fuzzed, and covered by the leak tests.
