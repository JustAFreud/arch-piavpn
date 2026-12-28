# Architecture

How the gateway works today. The reasons behind each choice are in `docs/decisions/`.

## The two containers

```
            LAN ──► host :WEBUI_PORT ──► vpn container (eth0, Docker network)
                                          │  one network namespace, shared
                                          ├─ piavpn  (root, NET_ADMIN only)
                                          └─ qBittorrent (no NET_ADMIN, no NET_RAW)
```

qBittorrent joins the vpn container's network namespace (`network_mode: service:vpn`), so it
has exactly the interfaces, routes and firewall that piavpn sets up, and no way to change them.
Everything below happens inside that one namespace.

## Processes

`piavpn run` is the container's main process: a small **parent** that never exits on errors,
except when it cannot close the network ("Startup order").
It takes piavpn's own ports and closes the network, then starts `piavpn core` and restarts it
whenever it exits, after 1 s and then up to once a minute (a core that ran for 5 minutes starts
the backoff over). If the container itself exited, qBittorrent would be left with no network
until it was restarted.

**piavpn's own ports** are the DNS forwarder's (UDP and TCP `127.0.0.1:53`) and the control
API's (TCP `127.0.0.1:8000`). Any program in the namespace may bind a port that is free, and
whoever binds these answers the namespace's DNS and receives the control API's credentials from
qBittorrent's image. So the parent binds them before anything else, marks them for the firewall
(`0x5154`, below) and holds them for the container's life. Every core inherits the three sockets
(file descriptors 3 to 5) and never binds them itself: a core started any other way refuses to
run. The ports are never free, not even while the core restarts. A port another program took
first stays useless to it: the firewall gives loopback traffic for these ports only to sockets
with piavpn's mark. The parent then retries every 5 s, with the network closed, and no core
starts until it holds all three (`cmd/piavpn/ports.go`). While no core serves them (it is
restarting, or the setup checks fail), the kernel keeps new connections and queries waiting on
the held sockets until a core does or the client gives up, instead of refusing them.
On shutdown the parent stops the core (SIGTERM, then SIGKILL after 10 s) and removes nothing.

## Startup order

1. **Hold piavpn's own ports** (the parent; see "Processes"). This takes microseconds and
   needs nothing else, so it goes before anything another container could race.
2. **Close the network** (the parent, then again the core). Install the routing rules, then
   the firewall with nothing open. Each is attempted even if the other fails: routing goes first
   because it needs no `nft`, and on its own it keeps traffic from the internet. This happens
   before the configuration is read, because Docker can start other containers at the same moment
   (after a host reboot it does not wait for the vpn container to be healthy: a race, which a
   nightly test of Docker restarts measures; see ADR 0002). qBittorrent does not take part in it:
   in `compose.yaml` it waits until the control API answers (step 6). piavpn logs "routing
   installed" and "network closed", so the log shows when each was in. If one layer fails, piavpn logs the
   error and retries every 5 seconds; nothing else happens until both are in. If neither can be
   installed (no `NET_ADMIN`), or the firewall still cannot at the third try (no `nf_tables` on
   the host), the parent exits: Docker then removes the namespace's interface, which is safer
   than running with it open, or closed by the routing alone. Docker restarts the container, which
   tries again in a new namespace; other containers stay in the old one, without a network.
3. **Start the watchdog** (every 30 s, below).
4. **Check the setup:** the configuration and the container (capabilities, sysctls, WireGuard,
   Docker subnet). A broken setup is logged and checked again every hour. The network stays
   closed and the container stays up, because exiting would leave qBittorrent without a network.
5. **Open the inbound ports:** the WebUI port and `INBOUND_PORTS`, from `WEBUI_ALLOWED_CIDRS`
   (private and home VPN ranges by default): the routing rules for their replies, then the
   firewall.
6. **Bring the tunnel up** and keep it up (below), with the DNS forwarder and the control
   interfaces beside it.

On shutdown nothing is removed, so the namespace stays closed until the container is gone.

## The tunnel (`internal/supervisor`)

One state machine, a single `switch` in `Supervisor.Run`:

```
INIT ──► CONNECTING ──► CONNECTED ──► RECONNECTING ──► CONNECTING ...
              │
              └─ bad credentials ──► AUTH_FAILED ──(30-60 min)──► CONNECTING
STOPPED: on request, until started.    CONFIG_ERROR: set by the core; the supervisor never starts.
```

**Requests** (from the control API and the CLI) are acted on between steps:

- **Stop** takes the tunnel down; the firewall stays closed, so nothing leaves. It lasts until
  Start, or until the container or the core restarts: the core keeps it in memory only. It does
  not wait for the step in progress: a connection attempt or a port-forwarding round is
  cancelled, and an attempt that a stop interrupted never reaches `CONNECTED` or asks for a
  port. The one exception is the login (one HTTPS request): it runs to its end, because PIA
  counts a refused login either way and only its answer tells piavpn to wait before the next
  one.
- **Start** (after Stop) and **Reconnect** connect again, to *another* server of the region: a
  reconnect is asked for when something is wrong with the current one. The forwarded port
  then changes. (A container restart, by contrast, starts with the first region again, and
  returns to the same server and port if the saved port is from that region.)
- Requested connections are at least a minute apart, so a client looping stop/start cannot
  churn through PIA's servers. A request that comes while one waits joins it: the wait does
  not grow. They never cut short the wait after refused credentials, even when they arrive
  during the refused login itself: a stop then stops, and a start or a restart stays in
  `AUTH_FAILED` until the wait is over.
- Only the latest wanted state counts, but a reconnect is never lost: qBittorrent's image
  restarts the VPN with a stop and, 5 s later, a start, and that must reconnect even if the
  supervisor was busy in between (in a port-forwarding call, for example).

**Connecting**, one attempt:

1. The firewall's bootstrap set is emptied. piavpn's own calls to PIA while the tunnel is down
   (DoH lookups of PIA's names, the token, the server list, addKey) all go through one dialler,
   which adds each address to the set just before it dials it; nothing else opens the set. Each
   call makes a new connection: one kept from an earlier attempt would be cut by this reset and
   hang. From step 6 until the next attempt or a stop, the same calls (a token renewed after a
   401, a server list asked for over the command socket) go through the tunnel instead, and the
   set stays empty: the supervisor makes that choice for each call, under the lock it changes
   the firewall with.
2. The server list: reused for 6 hours, fetched through DoH and verified with PIA's pinned key,
   and cached in `/state` (a verified cache up to 7 days old is used when PIA is unreachable).
3. The next region in `PIA_REGIONS` order that is online (and supports port forwarding, when
   `PORT_FORWARDING` is on), and a server in it: the one holding the saved forwarded port (see
   below), unless the last attempt in the region failed on it, or a request or recovery (below)
   left it and no other connection has been up since; otherwise one of the list at random,
   avoiding both. If the list names no other, the one that failed is tried again before the one
   that was left.
4. A token (reused for 20 hours, also across restarts of the core, and renewed on a 401), and
   a new WireGuard key, kept in memory only.
5. addKey is called on the server (PIA's pinned CA).
6. `wg0` is created if missing; the firewall opens to that endpoint only, and the bootstrap set
   is emptied; then `wg0` is configured, so its first handshake packet is let out.
7. A handshake must follow within 20 s.

A failed attempt moves to the next region at once, starting from the region of the lost
connection. After every region has failed, rounds are
spaced by an exponential backoff from 30 s to 15 min (±20%). Bad credentials wait 30-60 minutes
instead, so the account is not locked. No login is sent in the first 30 of them, whatever asks
for a token: port forwarding, which needs one while connected, waits too.

**Connected:** every 15 s the supervisor reads `wg0`. No peer, an error (for example `wg0`
deleted), or a handshake older than 180 s at two checks in a row means reconnecting. WireGuard
re-handshakes at least every two minutes while the 25 s keepalive flows, so a healthy tunnel
never gets there. A reconnect tries the same region first.

**Recovery:** Docker only marks a container unhealthy; nothing restarts it, and an exit would
take qBittorrent's network with it. So the supervisor itself moves to another server of the
region when a connected tunnel keeps failing in ways another server may fix:
- port forwarding is on and no port came within 10 minutes of connecting;
- the forwarded port has not been renewed for 20 minutes (binds are every 15; the health check
  reports the same age);
- every DNS query through the tunnel has failed for 5 minutes. The forwarder measures from the
  first failure to the latest with no answer between, so a quiet gateway proves nothing; the
  health check's canary asks every 30 s anyway.

It does so at most once every 30 minutes: a fault that is not the server's (the DNS provider
down, PIA's port service down everywhere) costs a short reconnect each half hour, not a loop.

## Port forwarding

With `PORT_FORWARDING=true` (the default), `internal/portforward` keeps a forwarded port on the
connected server, from the supervisor's loop (right after connecting, then on each 15 s check):

1. **A lease:** the saved one if it belongs to this server (same region, name and address).
   Otherwise, a new one from `getSignature`. A lease is also replaced 7 days before it expires
   (PIA's last about two months; a short one, after three quarters of its life), or when its
   port is one piavpn uses itself:
   `WEBUI_PORT`, the control API (8000) or `INBOUND_PORTS`. Opening such a port on the tunnel
   would expose that service to the internet.
2. **Bind:** `bindPort` with the lease, every 15 minutes, as PIA requires.
3. **Open:** the firewall's `fwd_port` set gets the port, accepted on `wg0` only. The status
   (`piavpn status`) shows the port and when it was bound.

Both calls go to `https://<server name>:19999` at the server's WireGuard address, as PIA's own
scripts do. They use an ordinary socket, so the route takes them through the tunnel. The
certificate is checked as for addKey.

**Failures never touch the tunnel:**
- When PIA refuses the lease (expired or unknown, HTTP 401/403/409), the lease is dropped and
  the next try asks for a new port.
- Any other failure retries the same lease.
- Retries back off from 30 s to 5 min, well inside the 15 minutes before PIA drops an unbound
  port.

**Why the port survives a restart:** the lease is saved in `/state` with its server's name and
address, and the supervisor picks that server when it tries its region. It does so even when the
current server list does not name it: PIA's list names a different subset of each region's servers on
each fetch. addKey still checks the server's name against PIA's pinned CA, and if the server is
gone, the next attempt uses one from the list. A reconnect to another server gets a new port;
the firewall closes the old one before each new connection.

**Health:** with port forwarding on, `piavpn health` also needs a port that is open and was
bound within the last 20 minutes.

**qBittorrent learns the port** from the control API (below), which its image polls. The image
then sets qBittorrent's listening port, binds it to `wg0`, and turns UPnP and random ports off.
piavpn holds no qBittorrent credentials.

**Status:** every change is written to `/run/piavpn/status.json`, which `piavpn status` prints
and `piavpn health` reads.

## Control interfaces (`internal/api`)

The core serves two, next to the tunnel:

**The control API** on `127.0.0.1:8000`, compatible with gluetun's: qBittorrent's image reads
the forwarded port from it (`GLUETUN_INCOMING_PORT=yes`). See
`docs/decisions/0003-port-sync-api.md`.

| Request | Answer |
|---|---|
| `GET /v1/portforward` (and the older `/v1/openvpn/portforwarded`) | `{"port":N}`; 0 until the port is bound and open, and while not connected |
| `GET /v1/vpn/status` | `{"status":"running"}` or `"stopped"`: the wanted state |
| `PUT /v1/vpn/status` with `{"status":"stopped"}` or `"running"` | a Stop or a Start request (see "Requests" above) |
| `GET /v1/publicip/ip` | the connected region; `public_ip` is empty (finding it would need an outside service) |

When qBittorrent's image gets no usable port for a while, it restarts the VPN: `stopped`, then
5 s later `running`. That is a reconnect to another server, which usually fixes a server whose
port forwarding is failing.

Only processes in the gateway's network namespace can reach it: it listens on loopback, and the
firewall never opens 8000 to the LAN or the tunnel. Requests must name `127.0.0.1` or
`localhost` (so a page in a browser cannot reach it by DNS rebinding). Basic auth is optional
(`compose.control-api-auth.yaml`); qBittorrent's image passes the credentials unquoted, so they
are letters and digits only. Exact routes; bodies up to 1 KiB, headers up to 4 KiB, 5 s to send
them, 16 connections at once.

**The command socket** `/run/piavpn/ctl.sock`, used by the CLI (`piavpn reconnect`, `stop`,
`start`, `regions`). It is in the vpn container's own `/run`, which qBittorrent's container does
not share, and only root can open it, so it needs no password. `regions` lists PIA's server
list as piavpn has it (fetching it if it is older than 6 hours).

Both log who asked for a change ("control API: stop requested", "command: stop"). The control
API serves on the socket the parent holds (see "Processes"); the command socket is the core's
own. If either stops serving, it is opened again every 30 s; the tunnel is not affected.

## DNS (`internal/dns`)

A forwarder on `127.0.0.1:53` (UDP and TCP) answers every DNS query in the namespace:

- **Who uses it:** every query on port 53. The firewall's `dns_redirect` sends each one there,
  whatever server it was addressed to: Docker's resolver (`127.0.0.11`, which resolv.conf
  names), a hardcoded `8.8.8.8`, an edited resolv.conf. Nothing may reach Docker's resolver on
  its own port. The vpn service also sets `dns: [127.0.0.1]`, so that Docker's resolver would
  forward to the forwarder even without the firewall (otherwise, on a host whose resolver is on
  loopback, Docker forwards from the host's network); the setup checks warn without it. Only a
  warning: containers sharing the namespace can edit its resolv.conf, and a check that stopped
  startup would let them keep the tunnel down.
- **Upstream (`DNS_MODE`):**
  - `doh` (default): DNS-over-HTTPS to the provider's fixed addresses (`DNS_PROVIDER`). HTTP/2
    connections are kept and reused, and checked with pings.
  - `plain`: plain DNS to the provider's addresses, over UDP, and TCP when an answer is too
    large.
  - `pia`: plain DNS to PIA's resolvers, which come with each connection (addKey's
    `dns_servers`) and are reachable only through the tunnel.

  Each query goes first to the address that answered last. If it fails, the next is asked at
  once; if it is silent for a second (dropped packets give no error), the next is asked too, and
  the first answer wins. One unreachable address thus costs a second, not every query.

  The forwarder's sockets carry the DNS mark (`0x5153`): exempt from the redirect, and routed
  into the tunnel like everything else. The firewall gives the mark no way out of `eth0`.
- **Tunnel down:** every query gets SERVFAIL at once. There is no fallback to a resolver
  outside the tunnel. (piavpn's own lookups of PIA's names, while connecting, are separate:
  the bootstrap DoH under "The tunnel" above.)
- **What leaves:** each query is rebuilt, not passed on: only the question and the DNSSEC
  flags, with a new random ID. Client EDNS options, such as a client subnet, are dropped.
- **What comes back:** an answer must be an answer, with the query's ID, to the same
  question; anything else is SERVFAIL. Answers are kept for their TTL (at most an hour; "no
  such name" at most 5 minutes) in a cache of 4,096 entries. Over UDP, an answer larger than
  the client takes (512 bytes, or its EDNS size up to 1,232) is sent truncated, and the client
  asks again over TCP.
- **Refused locally:** anything but a standard query for one question in class IN (NOTIMP or
  FORMERR), and zone transfers (REFUSED). Answers are never answered.
- **Limits:** 256 UDP queries answered at once, 32 TCP connections (10 s idle), 4 s per query.
- **Failures** are logged at most once a minute, with a count, and never with query names.
- **Health:** `piavpn health` asks the forwarder for a name that exists nowhere and is new each
  time, so only the upstream can answer it (NXDOMAIN); SERVFAIL or no answer is unhealthy.

The forwarder serves on the two sockets the parent holds (see "Processes"), which carry the
listener mark (`0x5154`): the firewall gives loopback traffic for port 53 only to them, so no
other program in the namespace can answer its queries. If the forwarder stops serving, it opens
them again every 30 s.

## What piavpn remembers (`/state`)

The `/state` volume survives restarts and upgrades. It holds:

- `serverlist`: the signed server list exactly as PIA sent it, verified again when read;
- `state.json` (`internal/state`, mode 0600, written atomically, with a schema version):
  - the addresses PIA's API names resolved to. When the DoH servers cannot be reached, these
    are used for up to 30 days, internet addresses only; TLS still checks the names, so an old
    address can only fail;
  - the forwarded port's lease: region, server name and address, port, expiry, and PIA's payload
    and signature. The payload contains the token the port was asked for with, so keep a backup of
    the volume as private as the secret files.

It never holds the PIA username or password, a hash of them, or the WireGuard private
key. A file from another schema version, or a damaged one, is ignored and replaced: everything in
it can be fetched again.

The PIA token is kept apart, in `/run/piavpn/token.json` (memory, gone when the container stops),
with a hash of the username it belongs to, so a changed username never reuses it. A restart of the
core reuses it; a container restart logs in once. After refused credentials the file holds the time
of the refusal instead, so a restarted core waits too. A token an older version saved in
`state.json` is removed at start.

## How packets flow

Out, from any process in the namespace (qBittorrent, or piavpn itself):

```
 a process in the namespace
   │
   ├─ DNS, to any server ──► nft dns_redirect ──► piavpn's forwarder, 127.0.0.1:53
   │                                                │ asks its upstream, socket mark 0x5153
   │                                                ▼
   └─ any other packet ─────────────────────────► routing: no mark 0xca6c, so table 51820
                                                    │
                       default dev wg0 ◄────────────┘  (without the tunnel: unreachable, so an error)
                             │
                             ▼
                       nft output: out wg0, accept   (any other way out: counted, dropped)
                             │
                       WireGuard encrypts it: UDP to the endpoint, socket mark 0xca6c
                             │ mark 0xca6c, so the main table
                             ▼
                       nft output: marked, to the endpoint, accept
                             │
                             ▼
                       eth0 ──► Docker host ──► internet ──► PIA server ──► the destination
```

In:
- **A peer, to the forwarded port:** PIA server, through the tunnel, `wg0`. nft input accepts
  the forwarded port on `wg0` only, and qBittorrent answers through the tunnel.
- **The LAN, to the WebUI:** host port, `eth0`. nft input accepts `WEBUI_PORT` (and
  `INBOUND_PORTS`) on `eth0`, from `WEBUI_ALLOWED_CIDRS` only, and gives the
  connection mark `0x1`. Its replies carry the mark, so the routing rules at 110 send them back
  by the main table through `eth0`, and nft output accepts them. Nothing else from the namespace can
  reach the LAN.

## The kill switch: two independent layers

Either layer alone keeps traffic off the internet. The leak matrix (`make leak`) removes each
one in turn and checks this. One exception is by design: routing alone still lets a WebUI
connection that was accepted while the firewall was in place answer its client. Its socket took
the connection's mark `0x1` when it was accepted (`net.ipv4.tcp_fwmark_accept`) and keeps it, also
if its program disconnects it and connects it somewhere else. So the rules at 110 take more than
the mark: only what is sent from an inbound port, to a network in `WEBUI_ALLOWED_CIDRS`, goes by
the main table. Anywhere else, the socket gets the tunnel table like any other. With the firewall
gone nothing marks new connections, so nothing else gets this route.

### Socket marks

Exceptions are keyed on socket marks. Setting a mark needs `NET_ADMIN` (or `NET_RAW`), which
only piavpn has.

| Mark | Meaning |
|---|---|
| `0xca6c` | WireGuard's own encrypted packets, to the endpoint |
| `0x5150` | piavpn's bootstrap calls to PIA while the tunnel is down |
| `0x5153` | the DNS forwarder's upstream queries |
| `0x5154` | piavpn's own listening sockets on 127.0.0.1 (DNS, control API); loopback traffic for their ports reaches only sockets with this mark |
| `0x1` | connection mark for LAN connections to an inbound port (the WebUI's replies) |

Replies carry their connection's mark too. The WireGuard and bootstrap marks are saved on the
connection when its first packet leaves, and every incoming packet gets its connection's mark
back before routing. This matters because the reverse-path filter checks an incoming packet's
source with the packet's own mark (`src_valid_mark=1`). An unmarked reply from PIA's servers or
the DoH servers would be checked against the tunnel's table, found unreachable while the tunnel
is down, and dropped. The test stack reaches its fake PIA through the Docker host so that this
path is tested (see `docs/development.md`).

### Firewall (`internal/firewall`)

One nftables table, `inet piavpn`, rendered from a commented template
(`internal/firewall/piavpn.nft.tmpl`). It is replaced atomically, never with `flush ruleset`,
because Docker's DNS rules live in the same namespace.

- **output:**
  - default drop, and IPv6 dropped;
  - Docker's resolver (`127.0.0.11`) dropped and counted: DNS goes to the forwarder instead;
  - allowed: loopback, the tunnel interface, marked WireGuard packets to the endpoint, marked
    bootstrap calls to PIA's addresses, and replies on marked WebUI connections;
  - everything else is counted (`blocked_egress`) and dropped. For TCP and UDP, the kernel
    also records the destination (address, protocol and port) in the dynamic set
    `blocked_dst`, with a packet count, for an hour, at most 64 at a time. `piavpn status`
    shows both, so a program trying to get around the tunnel through `eth0` is visible.
    Traffic with no route (anything for the internet while the tunnel is down) is refused by
    routing before the firewall, and is not counted. Drift checks ignore
    the set's contents, which the kernel changes. Both start from zero whenever piavpn reloads
    the table: on each connection, when the forwarded port opens, and after a repair.
- **input:**
  - default drop;
  - first, loopback traffic for piavpn's own ports (UDP 53, TCP 53 and 8000 on 127.0.0.1) is
    dropped and counted (`foreign_listener`) unless the socket it would reach carries the
    listener mark (`0x5154`): a program that bound one of them before piavpn receives nothing;
  - allowed: loopback, established connections, the inbound ports on eth0, and the forwarded
    port on the tunnel.
- **dns_redirect:** every port-53 query, to any server, goes to piavpn's forwarder on
  127.0.0.1.
- **postrouting:** drops and counts (`blocked_egress`) what is addressed to loopback but leaves
  by another interface. A program may bind its socket to an interface (`SO_BINDTODEVICE`), and
  its redirected DNS queries would otherwise go out there, in clear text.

`Verify` checks the live table against invariants (default-drop policies, only known accept
rules, IPv6 dropped first, piavpn's own ports kept for its sockets before anything is accepted, loopback destinations
kept off other interfaces)
independently of the template. The health check uses it.

A second table, `netdev piavpn_egress` (`internal/firewall/egress.nft`), sits on eth0's egress
hook, the last point before a frame reaches the device. Table inet piavpn sees only what the IP
stack sends; a process with `NET_RAW` can also write frames to eth0 through a packet socket,
which skip every IP hook. The egress filter accepts only packets that carry a route, which every
packet the IP stack sends does and a frame written directly does not (`meta rtclassid`, the
route's realm, matches nothing without a route), together with one of the marks that table inet
piavpn lets out of eth0, and ARP. So it also holds, if that table is ever missing, what routing
lets through: sockets bound to eth0. It drops and counts the rest (`raw_frames` without a route,
`unmarked` with one), queued or not (`PACKET_QDISC_BYPASS`). It is the same in every state, so it is
applied in its own transaction, beside the inet table, on kernels that can load it (the egress
hook needs Linux 5.16, and route realms `CONFIG_IP_ROUTE_CLASSID`); elsewhere piavpn warns at
startup. It does not cover every way a `NET_RAW` holder can send: frames from an AF_XDP socket
skip the egress hook (tested on Linux 7.0), which is why no container in the namespace may keep
`NET_RAW`.

### Routing (`internal/netcfg`)

| Priority | Rule | Why |
|---|---|---|
| 100 | mark `0x5150` → main | bootstrap calls use the normal route while the tunnel is down |
| 110 | mark `0x1`, from an inbound port, to an allowed network → main (one rule for each port and network, once the configuration is read) | WebUI replies go back to the LAN |
| 32764 | main, without its default route | the Docker network's own route (the reverse-path filter needs it) |
| 32765 | not mark `0xca6c` → table 51820 | everything else goes to the tunnel table |

Table 51820 holds `default dev wg0` once the tunnel is up, and always a permanent
`unreachable default`, so without the tunnel there is simply no route.

## Drift and repair

Every 30 seconds the watchdog compares the live firewall table with the expected one and
re-applies it if they differ. It checks the routing rules and the unreachable route and restores
them, removing any rule that is neither piavpn's nor the kernel's (a second rule at priority 0
included). piavpn's rules must match in full, their action ("look up the table", not `nop`) and
suppressors included. It also removes every route that could take unmarked traffic around the
tunnel table: a unicast route in the local table, any route in the main table but its default
routes and the connected routes the kernel made for the addresses of Docker's networks (an
on-link route needs only a neighbour entry to reach the internet), and anything in the tunnel
table but the tunnel's routes and the unreachable default. It restores the egress filter if it
changed or went missing, and logs any frames the filter dropped since the last check. Each
repair is logged as "drift detected" (see `docs/troubleshooting.md`). A repair that fails, for
example because another process holds an `owner` table in piavpn's place, is recorded in
`/run/piavpn/repair-failed` until a round needs no repair, and the health check reports it.

`piavpn health`, Docker's health check, is healthy only when the setup checks pass, the live
firewall, egress filter (where the kernel can load it) and routing hold the kill switch's rules, the watchdog's last round restored everything it had to, the supervisor reports `CONNECTED`, and `wg0`
itself has a peer with a handshake under 3 minutes old (the status file alone could be left over
from a core that died); DNS must answer through the tunnel, and the control API must answer
(the parent holds its socket, so only an answer shows a core serves it). qBittorrent starts only once the gateway is healthy, so it never starts
without a tunnel; if the tunnel drops later, the kill switch keeps its traffic in.

## Code layout

| Path | Contents |
|---|---|
| `cmd/piavpn` | the binary: `run` (parent), `core`, and the commands (`status`, `reconnect`, `stop`, `start`, `regions`, `health`, `check`, `version`) |
| `assets` | PIA's pinned CA and server-list key, with checksums |
| `internal/config` | settings from the environment and secret files, with validation |
| `internal/preflight` | container checks: capabilities, sysctls, WireGuard, subnet, DNS setting |
| `internal/firewall` | the nftables template, `Verify`, apply and repair |
| `internal/netcfg` | policy routing and the `wg0` interface, over netlink and wgctrl |
| `internal/pia` | PIA's API: signed server list, token, addKey, port forwarding, bootstrap DoH |
| `internal/supervisor` | the tunnel's state machine |
| `internal/portforward` | keeping a forwarded port |
| `internal/state` | what piavpn remembers across restarts (`/state/state.json`, and the token in `/run`) |
| `internal/api` | the control API and the command socket |
| `internal/dns` | the DNS forwarder on 127.0.0.1:53 and its health canary |
| `test/integration` | runs `-tags integration` tests in privileged throwaway containers |
| `test/hardening` | checks the running stack's isolation |
| `test/leak` | the leak matrix |
| `test/probe` | acts from qBittorrent's place in the namespace: every way out the leak matrix tries, and the requests and listeners the other suites need |
| `test/fakepia` | a fake PIA, in-process for unit tests and as a container with a real WireGuard server |
| `test/e2e` | end-to-end tests of the whole gateway against the fake PIA, and with the real qBittorrent image |
| `test/upgrade` | an upgrade from the published release, and a rollback to it |
| `test/soak` | faults at random for hours (nightly) |
| `test/reboot` | restarts of the Docker daemon, as a host reboot (nightly; it stops every container on the machine) |
| `test/canary` | the published image against the real PIA (nightly, once a test account is set up: `docs/maintenance.md`) |
| `test/lib` | what the suites share: the test stack (`compose.yaml` plus the fake PIA, `fakepia.yaml`, in `stack.sh`), reporting (`check.sh`), and packet capture (`capture.sh`) |
