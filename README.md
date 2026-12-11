# arch-piavpn

A VPN gateway container, built on Arch Linux, that connects to
[Private Internet Access](https://www.privateinternetaccess.com/) over WireGuard and provides the
network for a [qBittorrent](https://github.com/binhex/arch-qbittorrent) container.

- **Kill switch:** traffic leaves only through the tunnel; if the tunnel is down, nothing leaves.
- **Port forwarding:** obtains a PIA forwarded port, keeps it alive, and tells qBittorrent
  whenever it changes.
- **Private DNS:** all DNS goes through the tunnel to an encrypted resolver (Quad9 by default),
  even queries addressed to another server. While the tunnel is down, names do not resolve.
- **Hardened:** read-only filesystem, a single Linux capability (`NET_ADMIN`), credentials as
  Docker secrets.

> **Status: under development.** It is not usable yet. Progress is tracked by milestone; see
> `docs/` for the design and `docs/decisions/` for the reasoning behind it.

## Configuration

Settings are environment variables on the `vpn` service. piavpn's credentials are never
environment variables: they are files passed as Compose secrets, so `docker inspect` cannot
reveal them.
Every setting is checked at startup, and every problem is reported at once with its fix. Run
the check by hand with `docker compose run --rm vpn piavpn check`. Once the gateway runs,
`docker compose exec vpn piavpn status` shows the tunnel's state, region and last error.

| Variable | Default | Meaning |
|---|---|---|
| `PIA_REGIONS` | *(required)* | PIA region ids in order of preference, comma-separated, e.g. `de-frankfurt,nl_amsterdam`. The next region is used when one fails. |
| `PORT_FORWARDING` | `true` | Obtain and keep a forwarded port. Only regions with port forwarding are used; with `false`, the others (such as most US regions) are too. |
| `WEBUI_PORT` | `8080` | qBittorrent's WebUI port, reachable from the LAN. Must match qBittorrent's own setting. |
| `INBOUND_PORTS` | *(none)* | Extra TCP ports reachable from the LAN, comma-separated. |
| `WEBUI_ALLOWED_CIDRS` | *(any)* | IPv4 networks allowed to reach the WebUI, e.g. `192.168.1.0/24`. |
| `WG_MTU` | `1420` | WireGuard MTU, 1280-1500. Lower it if large transfers stall. |
| `DNS_MODE` | `doh` | `doh` (DNS-over-HTTPS), `plain` (plain DNS through the tunnel) or `pia` (PIA's resolver). |
| `DNS_PROVIDER` | `quad9` | `quad9`, `cloudflare`, `mullvad` or `custom`. |
| `DNS_UPSTREAMS` | *(none)* | With `custom` only. DoH: `https://IP/path#tls-name`, e.g. `https://9.9.9.9/dns-query#dns.quad9.net`. Plain: IP addresses. At most 4. |
| `CONTROL_API_USERNAME` | *(off)* | Turns on basic auth for the local control API (see below). Letters and digits. |
| `QBT_PUSH` | `false` | Also set the port in qBittorrent 5.2+ directly, with an API key (see below). Needs `PORT_FORWARDING=true`. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |
| `LOG_FORMAT` | `text` | `text` or `json`. |

| Secret file (default path) | Variable to change the path | Needed |
|---|---|---|
| `/run/secrets/pia_username` | `PIA_USERNAME_FILE` | always |
| `/run/secrets/pia_password` | `PIA_PASSWORD_FILE` | always |
| `/run/secrets/control_api_password` | `CONTROL_API_PASSWORD_FILE` | with `CONTROL_API_USERNAME`; 12-128 letters and digits. `make secrets` copies it from `.env` |
| `/run/secrets/qbt_api_key` | `QBT_API_KEY_FILE` | with `QBT_PUSH=true`. `make qbt-api-key` saves it |

Secret files hold one line, and must be owned by root with mode `0400` on the host
(`make secrets` sets this up). The ports 53 and 8000 are used inside the container and cannot be
chosen for the WebUI or inbound ports.

qBittorrent's image learns the forwarded port from piavpn's control API on `127.0.0.1:8000`
(`GLUETUN_INCOMING_PORT=yes` in its service), then sets it, binds to the tunnel and turns UPnP
off. With `PORT_FORWARDING=false`, set `GLUETUN_INCOMING_PORT=no` in `.env`: without a port,
the image restarts the VPN every few minutes looking for one.

**Setting the port directly (optional).** For a qBittorrent image that does not read the
control API, piavpn can set the port itself through qBittorrent's WebUI API (qBittorrent 5.2 or
later), with an API key: create one in the WebUI (Options, WebUI, API key), add
`COMPOSE_FILE=compose.yaml:compose.qbt-push.yaml` to `.env`, run `make qbt-api-key` and paste
the key, then `docker compose up -d --force-recreate vpn`. piavpn sets the listening port, turns
UPnP and random ports off and binds qBittorrent to the tunnel. It checks every minute, and
logs "qBittorrent: listening on the forwarded port" when it changes something. The WebUI must
use HTTP (the request never leaves the container's loopback).

**Basic auth on the control API (optional).** The API can stop and restart the tunnel (never
open the network), and only containers sharing the vpn container's network reach it. If you
add containers there besides qBittorrent, keep them out of it with three lines in `.env`, then
`chmod 600 .env`, `make secrets` (it copies the password into the secret file piavpn reads; run
it again after changing the password) and `docker compose up -d`:

```sh
COMPOSE_FILE=compose.yaml:compose.control-api-auth.yaml
CONTROL_API_USERNAME=qbit
CONTROL_API_PASSWORD=...        # 12-128 letters and digits
```

piavpn reads the password from that file. qBittorrent's image takes it only as an environment
variable, so `docker inspect` shows it there, and a compromised qBittorrent knows it. Note that
containers sharing the vpn container's network also reach qBittorrent's WebUI without its
password: qBittorrent's image turns on "bypass authentication for clients on localhost".

## Managing the gateway

```sh
docker compose exec vpn piavpn status      # state, server, forwarded port, handshake, last error, what was blocked
docker compose exec vpn piavpn reconnect   # move to another server of the region (the port changes)
docker compose exec vpn piavpn stop        # take the tunnel down; nothing leaves until "start"
docker compose exec vpn piavpn start       # connect again, to another server
docker compose exec vpn piavpn regions     # PIA's regions: which forward ports, which are in PIA_REGIONS
```

Requested reconnects are at most once a minute. A stop lasts until `start`, or until the
container restarts. A restart, by contrast, returns to the same server and forwarded port.

## Documentation

| Document | Contents |
|---|---|
| `docs/architecture.md` | How the gateway works: processes, startup order, the tunnel, kill switch, routing, repair, health |
| `docs/troubleshooting.md` | Known failure modes: symptom, how to confirm, fix |
| `docs/security.md` | Threat model: what is protected, from whom, and the tests for each protection |
| `docs/development.md` | Development environment, everyday commands, the test stack and fake PIA, adding a setting |
| `docs/decisions/` | Architecture decision records |
| `SECURITY.md` | How to report a vulnerability |

The quick start is added once the container can connect.

## License

GPL-3.0. See `LICENSE`.
