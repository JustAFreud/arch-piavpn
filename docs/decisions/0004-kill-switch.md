# 0004: nftables kill switch with fail-closed policy routing

**Status:** Accepted

## Context
No packet from the namespace may leave outside the tunnel, in any state: starting, connecting,
reconnecting, stopped, misconfigured, or after the control process crashes.

## Decision
Two independent layers, both installed before configuration is even parsed:
1. **Routing:** unmarked traffic uses a table whose only routes are `default dev wg0` and a
   permanent `unreachable default`. Without the tunnel there is no route. Before it, the main
   table is consulted without its default route (`suppress_prefixlength 0`, as wg-quick does),
   so the Docker network itself stays reachable.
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
- Deleting either layer alone still leaks nothing to the internet; the leak matrix
  (`test/leak/run.sh`) removes each one in turn and captures what leaves. With the firewall
  removed, WebUI connections it accepted keep answering their clients: the kernel gave each
  one's socket the connection's mark when it was accepted, and the rules at 110 route that mark by
  the main table. The socket keeps the mark if its program connects it somewhere else, so those
  rules also need an inbound port as the source and a network of `WEBUI_ALLOWED_CIDRS` as the
  destination. Nothing marks new connections without the firewall.
- With the firewall removed, routing alone still lets unmarked traffic reach the Docker network
  (in practice, the Docker host). The kernel's reverse-path filter needs that route: it checks
  the sender of every incoming packet, ARP included, with an unmarked lookup, so without it the
  host cannot even find the container and the WebUI is unreachable. Turning the filter off
  instead would need per-interface sysctls whose handling differs between Docker versions.
- A socket bound to eth0 (`SO_BINDTODEVICE`, which any program may use) is sent "on-link" when
  routing fails. It cannot use the Docker gateway, but it reaches whoever on the Docker network
  answers ARP for its destination, and a host with proxy ARP answers for the whole internet and
  forwards it. The firewall drops it, and so does the egress filter when the firewall is missing
  (below); with routing alone, nothing does.
- Rules that are not ours or the kernel's are removed by the watchdog, wherever they are, and
  so are routes that unmarked traffic could use to get around the tunnel table (in the local,
  main and tunnel tables; Docker's own routes stay).
- No container in the namespace may have `NET_RAW` or `NET_ADMIN`: with `NET_RAW` it can forge
  marks and send raw frames (packet sockets) that no rule in the namespace's IP hooks sees.
  Docker grants `NET_RAW` by default, so every container added to the namespace must drop it;
  `make hardening` checks all of them.
- The kernel records where blocked TCP and UDP packets were going (`blocked_dst`, at most 64
  entries for an hour), for `piavpn status`. It is filled by its own rule before the drop, so a
  full set changes nothing (`TestLiveFullBlockedSetStillDrops`). The drift check ignores only
  that set's contents.

## Update (2026-12): installing the layers independently

A security review found that the two layers were not independent when they were installed:
piavpn installed the firewall first and stopped at its error, so a host kernel that could not
load it left the namespace with no kill switch at all, while piavpn kept the container running.
Now:
- the routing goes in first (it needs no `nft`), and each layer is attempted even if the other
  fails, so either one alone closes the namespace;
- if neither can be installed, the parent exits rather than keep an open namespace alive;
  Docker then removes its interface;
- a firewall change records the spec asked for before `nft` runs, so the watchdog restores the
  newest table, never an older one that might be more open (reading a committed change back can
  fail).

## Update (2026-12): frames that bypass the IP stack

The same review showed that both layers act on the IP stack only: a container in the namespace
with `NET_RAW`, which Docker grants by default, can write whole frames to eth0 through a packet
socket, and they leave without passing either. A third, independent piece now sits on eth0's
egress hook (`table netdev piavpn_egress`). It cannot use marks (`NET_RAW` can forge them) or
connection tracking (not available on that hook); it accepts what carries a route, which only
the IP stack gives a packet, and ARP. Anything the IP stack sends has passed the firewall, so the
filter adds no exception of its own, and it is the same table in every state (since then it also
needs one of piavpn's marks: next section). It needs Linux
5.16, so piavpn skips it, with a warning, where nft cannot load it. It does not cover every
`NET_RAW` path: frames from an AF_XDP socket skip the egress hook. So no container in the
namespace may keep `NET_RAW`, and the hardening check verifies that.

## Update (2026-12): the egress filter repeats the marks

A later review pointed out that a socket bound to eth0 does have a route, to any address, when
routing refuses that address to everyone else. With the firewall table gone, the egress filter
therefore let it out. The filter now also needs one of the three marks the firewall lets out of
eth0 (WireGuard, the bootstrap calls, WebUI connections). A mark needs `NET_ADMIN` or `NET_RAW`,
and a frame written directly with a forged mark still has no route. So:
- with the firewall in, nothing changes: it accepts only those marks on eth0 already. It sets the
  WebUI's mark on the replies the kernel makes without a socket (a reset when qBittorrent is not
  running), which would otherwise be dropped and leave the client waiting;
- with the firewall table gone, nothing unmarked leaves, to the Docker network either, until the
  watchdog restores it;
- it cannot help where nft installs nothing at all, as it is loaded by nft too.

Packets dropped for having no mark have a counter of their own (`unmarked`): `raw_frames` says
that a container has `NET_RAW`, and these do not.

## Update (2026-12): where WebUI replies may go

The same review showed that an accepted socket is not tied to its client: a program can disconnect
it and connect it anywhere, and it keeps mark `0x1`. The firewall drops that, but with the
firewall table gone, a rule on the mark alone sent it out of eth0, to the internet too. Now:
- the rules at 110 are made from the configuration, one for each inbound port and allowed network,
  and match the mark, the source port and the destination. The drift check compares all of them;
- `WEBUI_ALLOWED_CIDRS` defaults to private and home VPN ranges, not to any address. An allowed
  internet address, or `0.0.0.0/0`, is one that such a socket could reach in those 30 seconds, so
  allowing any is a choice the user makes;
- the parent closes the network without these rules. Nothing carries the mark before the firewall
  is in, and nothing is open to the LAN before the configuration is read.

The rules do not name the protocol: only TCP connections ever get the mark, and the netlink library
writes that field in a way the kernel logs a warning about on the host, once for every rule.

## Update (2026-12): no firewall, no network

Until now piavpn kept running, and trying, for as long as nft could install nothing: the routing
alone keeps traffic from the internet. But a socket bound to eth0 gets a route to any address, and
where something on the Docker network answers for internet addresses, its packets leave. The egress
filter stops that only where nft works. So the parent now tries the firewall three times, 10
seconds in all, and then exits, as it does when neither layer goes in.

Exiting takes the network away from every container in the namespace: when the container that made
it stops, Docker removes eth0 from it, also while others still use it. The leak matrix checks that
("firewall cannot be installed"). Docker's restart policy then starts piavpn again, in a new
namespace; the others stay in the old one, without an interface, until they are recreated.

The price is that qBittorrent has to be recreated once the host is fixed. That is acceptable: it
could not reach anything before either, and a host does not usually lose `nf_tables` while it runs.
A firewall that was installed and fails later is another case: its table stays in the kernel, and
the watchdog keeps trying to restore it.
