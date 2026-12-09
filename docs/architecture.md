# Architecture

How the gateway works today. Sections are added as each part is built (tunnel, port forwarding,
control API, DNS forwarder). The reasons behind each choice are in `docs/decisions/`.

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

## Startup order (`piavpn run`)

1. **Close the network.** Install the firewall with nothing open and the routing rules. This
   happens before the configuration is read, because Docker can start qBittorrent at the same
   moment (it ignores start order after a host reboot). On failure piavpn logs the error and
   retries every 5 seconds; nothing else happens until it succeeds.
2. **Start the watchdog** (every 30 s, below).
3. **Check the setup:** the configuration and the container (capabilities, sysctls, WireGuard,
   Docker subnet). A broken setup is logged and checked again every hour. The network stays
   closed and the container stays up, because exiting would leave qBittorrent without a network.
4. **Open the inbound ports:** the WebUI port and `INBOUND_PORTS`, from `WEBUI_ALLOWED_CIDRS`
   if set.

On shutdown nothing is removed, so the namespace stays closed until the container is gone.

## The kill switch: two independent layers

Either layer alone keeps traffic off the internet. The leak matrix (`make leak`) removes each
one in turn and checks this.

### Socket marks

Exceptions are keyed on socket marks. Setting a mark needs `NET_ADMIN`, which only piavpn has.

| Mark | Meaning |
|---|---|
| `0xca6c` | WireGuard's own encrypted packets, to the endpoint |
| `0x5150` | piavpn's bootstrap calls to PIA while the tunnel is down |
| `0x5153` | the DNS forwarder's upstream queries |
| `0x1` | connection mark for LAN connections to an inbound port (the WebUI's replies) |

### Firewall (`internal/firewall`)

One nftables table, `inet piavpn`, rendered from a commented template
(`internal/firewall/piavpn.nft.tmpl`). It is replaced atomically, never with `flush ruleset`,
because Docker's DNS rules live in the same namespace.

- **output:**
  - default drop, and IPv6 dropped;
  - allowed: loopback, the tunnel interface, marked WireGuard packets to the endpoint, marked
    bootstrap calls to PIA's addresses, and replies on marked WebUI connections;
  - everything else is counted (`blocked_egress`) and dropped.
- **input:**
  - default drop;
  - allowed: established connections, the inbound ports on eth0, and the forwarded port on the
    tunnel.
- **dns_redirect:** every port-53 query, to any server, goes to piavpn's forwarder on
  127.0.0.1.

`Verify` checks the live table against invariants (default-drop policies, only known accept
rules, IPv6 dropped first) independently of the template. The health check uses it.

### Routing (`internal/netcfg`)

| Priority | Rule | Why |
|---|---|---|
| 100 | mark `0x5150` → main | bootstrap calls use the normal route while the tunnel is down |
| 110 | mark `0x1` → main | WebUI replies go back to the LAN |
| 32764 | main, without its default route | the Docker network's own route (the reverse-path filter needs it) |
| 32765 | not mark `0xca6c` → table 51820 | everything else goes to the tunnel table |

Table 51820 holds `default dev wg0` once the tunnel is up, and always a permanent
`unreachable default`, so without the tunnel there is simply no route.

## Drift and repair

Every 30 seconds the watchdog compares the live firewall table with the expected one and
re-applies it if they differ. It checks the routing rules and the unreachable route and restores
them, removing any rule that is neither piavpn's nor the kernel's. Each repair is logged as
"drift detected" (see `docs/troubleshooting.md`).

`piavpn health`, Docker's health check, re-runs the setup checks and verifies the live firewall
and routing. An unhealthy gateway keeps qBittorrent from starting.

## Code layout

| Path | Contents |
|---|---|
| `cmd/piavpn` | the binary: `run`, `health`, `check`, `version` |
| `internal/config` | settings from the environment and secret files, with validation |
| `internal/preflight` | container checks: capabilities, sysctls, WireGuard, subnet |
| `internal/firewall` | the nftables template, `Verify`, apply and repair |
| `internal/netcfg` | policy routing over netlink |
| `test/integration` | runs `-tags integration` tests in privileged throwaway containers |
| `test/hardening` | checks the running stack's isolation |
| `test/leak` | the leak matrix and its probe |
