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

## Requirements

- A Linux host (x86-64) with the WireGuard kernel module: built into Linux 5.6 and later. Check
  with `sudo modprobe wireguard && lsmod | grep wireguard`.
- Docker Engine 25 or later, with the Compose plugin 2.17 or later.
- `make` and `sudo`, for the secret files.
- A Private Internet Access subscription: the username (like `p1234567`) and password.

## Quick start

```sh
git clone https://github.com/JustAFreud/arch-piavpn.git && cd arch-piavpn
cp .env.example .env              # then edit: PIA_REGIONS, PUID/PGID, QBT_CONFIG_DIR, DOWNLOADS_DIR
make secrets                      # asks for the PIA username and password
docker compose run --rm vpn piavpn check
docker compose up -d
docker compose exec vpn piavpn status
```

- The image is `ghcr.io/justafreud/arch-piavpn`, signed by this repository's release workflow;
  see "Verifying the image" to check it before you run it.
- `docker compose run --rm vpn piavpn check` reports every configuration problem at once, with
  its fix.
- `docker compose up -d` starts the vpn container. qBittorrent starts once it is healthy: the
  tunnel is up and DNS answers through it, usually within 30 seconds.
- `piavpn status` should show `CONNECTED` and, after a few seconds, a `port`.
- qBittorrent's WebUI is on `http://HOST:8080` (`WEBUI_PORT`). The user is `admin`. qBittorrent's
  image makes up a password on first start and keeps it in a file only `PUID` can read:
  `cat qbittorrent/qBittorrent/config/.webui_auto_password` (under `QBT_CONFIG_DIR`). Change it
  under Options, WebUI if you like; the image keeps your change.
- Within a minute, qBittorrent's listening port is the forwarded port, bound to `wg0`.
- `docker compose exec vpn piavpn regions` lists the region ids for `PIA_REGIONS`, and which of
  them forward ports.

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

Secret files hold one line, and must be owned by root with mode `0400` on the host.
`make secrets` sets this up, in `./secrets`, or in `SECRETS_DIR` if `.env` sets it. The ports 53 and 8000 are used inside the container and cannot be
chosen for the WebUI or inbound ports.

qBittorrent's image learns the forwarded port from piavpn's control API on `127.0.0.1:8000`
(`GLUETUN_INCOMING_PORT=yes` in its service), then sets it, binds to the tunnel and turns UPnP
off. With `PORT_FORWARDING=false`, set `GLUETUN_INCOMING_PORT=no` in `.env`: without a port,
the image restarts the VPN every few minutes looking for one.

**Setting the port directly (optional).** For a qBittorrent image that does not read the
control API, piavpn can set the port itself through qBittorrent's WebUI API (qBittorrent 5.2 or
later), with an API key: create one in the WebUI (Options, WebUI, API key), add
`COMPOSE_FILE=compose.yaml:compose.qbt-push.yaml` to `.env`, run `make qbt-api-key` and paste
the key, then `docker compose up -d --force-recreate`. piavpn sets the listening port, turns
UPnP and random ports off and binds qBittorrent to the tunnel. It checks every minute, and
logs "qBittorrent: listening on the forwarded port" when it changes something. The WebUI must
use HTTP (the request never leaves the container's loopback).

**Basic auth on the control API (optional).** The API can stop and restart the tunnel (never
open the network), and only containers sharing the vpn container's network reach it. If you
add containers there besides qBittorrent, keep them out of it with three lines in `.env`, then
`chmod 600 .env`, `make secrets` (it copies the password into the secret file piavpn reads; run
it again after changing the password) and `docker compose up -d --force-recreate`:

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
docker compose exec vpn piavpn status      # state, server, forwarded port, handshake, last error, what was blocked, memory
docker compose exec vpn piavpn reconnect   # move to another server of the region (the port changes)
docker compose exec vpn piavpn stop        # take the tunnel down; nothing leaves until "start"
docker compose exec vpn piavpn start       # connect again, to another server
docker compose exec vpn piavpn regions     # PIA's regions: which forward ports, which are in PIA_REGIONS
```

Requested reconnects are at most once a minute. A stop lasts until `start`, or until the
container restarts. A restart, by contrast, returns to the same server and forwarded port.

piavpn looks after itself: a lost tunnel is reconnected, a server whose port forwarding or DNS
keeps failing is left for another one, and a changed firewall or routing table is put back.
Docker's health status (`docker compose ps`) shows when something is wrong; the container never
exits because of it, so qBittorrent never loses the kill switch.

## Upgrading and rolling back

Note the image in use first, to roll back to: `docker compose images vpn`.

```sh
git pull                          # the compose file and documentation
docker compose pull               # the newest images
docker compose up -d              # recreates what changed, qBittorrent with the vpn container
```

- Images are tagged `latest`, by date (`20261211`, or `20261211.2` for a second release that
  day) and by commit (`sha-…`). A date tag never moves to another image. To upgrade only when
  you choose, set `VPN_IMAGE=ghcr.io/justafreud/arch-piavpn:20261211` (say) in `.env`.
- Releases follow every change to the image's code, and Arch Linux's weekly base image update
  (security updates included).

- piavpn returns to the same server and forwarded port after an upgrade: they are kept in the
  `state` volume.
- qBittorrent's network belongs to the vpn container, so it must restart whenever that
  container does. `docker compose up -d` (the whole project) and `docker compose restart vpn`
  see to it. Restarting or recreating the vpn container alone does not: `docker restart`,
  `docker compose up -d --force-recreate vpn`, or Watchtower, which updates one container at a
  time. Both services carry the label that tells Watchtower to skip them. If it happens, see
  `docs/troubleshooting.md` ("qBittorrent has no network").
**Rolling back:** set `VPN_IMAGE` in `.env` to the earlier date tag (or `name@sha256:...`),
then `docker compose up -d`. An older piavpn ignores a state file it does not understand and
fetches everything in it again. The forwarded port may change once.

## Verifying the image

Each release is signed by this repository's release workflow on `main`, without a long-lived
key: the signing certificate names the workflow, and the signature is recorded in the public
Rekor transparency log. The image also carries an SBOM (every package and Go module in it)
and a build provenance attestation, which the signature covers. With cosign 3 or later:

```sh
scripts/verify-release.sh ghcr.io/justafreud/arch-piavpn:latest
```

or by hand:

```sh
cosign verify ghcr.io/justafreud/arch-piavpn:latest \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/JustAFreud/arch-piavpn/\.github/workflows/release\.yml@refs/heads/main$'
docker buildx imagetools inspect ghcr.io/justafreud/arch-piavpn:latest --format '{{json .SBOM}}'
```

`cosign verify` prints the digest it checked. To run exactly that image, even if the tag moves
later, set `VPN_IMAGE=ghcr.io/justafreud/arch-piavpn@sha256:...` in `.env`.

**Building it yourself** instead: `make image` builds `arch-piavpn:dev` (Docker only, no Go
needed); add `VPN_IMAGE=arch-piavpn:dev` to `.env`. To keep a known-good build before making a
new one: `docker tag arch-piavpn:dev arch-piavpn:previous`.

## Documentation

| Document | Contents |
|---|---|
| `docs/architecture.md` | How the gateway works: processes, startup order, the tunnel, kill switch, routing, repair, health |
| `docs/troubleshooting.md` | Known failure modes: symptom, how to confirm, fix |
| `docs/security.md` | Threat model: what is protected, from whom, and the tests for each protection |
| `docs/development.md` | Development environment, everyday commands, the test stack and fake PIA, adding a setting |
| `docs/decisions/` | Architecture decision records |
| `SECURITY.md` | How to report a vulnerability |

## License

GPL-3.0. See `LICENSE`.
