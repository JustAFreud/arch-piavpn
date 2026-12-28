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

**Coming from `binhex/arch-qbittorrentvpn`?** Its images are removed on 1 March 2027. Your
qBittorrent folder carries over unchanged: see
[Moving from binhex/arch-qbittorrentvpn](#moving-from-binhexarch-qbittorrentvpn).

## Requirements

- A Linux host (x86-64) with the WireGuard kernel module: built into Linux 5.6 and later. Check
  with `sudo modprobe wireguard && lsmod | grep wireguard`. Linux 5.16 or later also gets the
  egress filter, which drops frames that containers with `NET_RAW` write to the network
  directly; on older kernels piavpn warns that it is off.
- Docker Engine 25 or later, with the Compose plugin 2.17 or later.
- `make` and `sudo`, for the secret files.
- A Private Internet Access subscription: the username (like `p1234567`) and password.

## Quick start

```sh
git clone https://github.com/JustAFreud/arch-piavpn.git && cd arch-piavpn
cp .env.example .env              # then edit: PIA_REGIONS, QBITTORRENT_WEBUI_PASSWORD, PUID/PGID, QBT_CONFIG_DIR, DOWNLOADS_DIR
chmod 600 .env                    # it holds the WebUI password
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
- qBittorrent's WebUI is on `http://HOST:8080` (`WEBUI_PORT`). Log in as `admin` with
  `QBITTORRENT_WEBUI_PASSWORD`. Write it in single quotes in `.env`: unquoted, Compose reads
  `$NAME` in it as a variable and drops everything after ` #`. It becomes qBittorrent's password
  on the first start; to change it later, change it in the WebUI (Options, WebUI) and in `.env`.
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
| `WEBUI_ALLOWED_CIDRS` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` | IPv4 networks allowed to reach the WebUI and `INBOUND_PORTS`: by default the private ranges, and the one home VPNs such as Tailscale use (some internet providers use it for their customers too). Narrow it to your LAN, e.g. `192.168.1.0/24`. To reach the WebUI from an internet address, add that address; `0.0.0.0/0` allows any. |
| `WG_MTU` | `1420` | WireGuard MTU, 1280-1500. Lower it if large transfers stall. |
| `DNS_MODE` | `doh` | `doh` (DNS-over-HTTPS), `plain` (plain DNS through the tunnel) or `pia` (PIA's resolver). |
| `DNS_PROVIDER` | `quad9` | `quad9`, `cloudflare`, `mullvad` or `custom`. |
| `DNS_UPSTREAMS` | *(none)* | With `custom` only. DoH: `https://IP/path#tls-name`, e.g. `https://9.9.9.9/dns-query#dns.quad9.net`, with internet addresses only (piavpn also uses them outside the tunnel to find PIA). Plain: IP addresses, on the internet or PIA's own (`10.0.0.0/8`): nothing on your LAN can be reached through the tunnel. At most 4. |
| `CONTROL_API_USERNAME` | *(off)* | Turns on basic auth for the local control API (see below). Letters and digits. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. `debug` adds only the control API's connection errors. |
| `LOG_FORMAT` | `text` | `text` or `json`. |

| Secret file (default path) | Variable to change the path | Needed |
|---|---|---|
| `/run/secrets/pia_username` | `PIA_USERNAME_FILE` | always |
| `/run/secrets/pia_password` | `PIA_PASSWORD_FILE` | always |
| `/run/secrets/control_api_password` | `CONTROL_API_PASSWORD_FILE` | with `CONTROL_API_USERNAME`; 12-128 letters and digits. `make secrets` copies it from `.env` |

Secret files hold one line, and must be owned by root with mode `0400` on the host.
`make secrets` sets this up, in `./secrets`, or in `SECRETS_DIR` if `.env` sets it. The ports 53 and 8000 are used inside the container and cannot be
chosen for the WebUI or inbound ports.

These settings in `.env` are for Compose and the qBittorrent container:

| Variable | Default | Meaning |
|---|---|---|
| `QBITTORRENT_WEBUI_PASSWORD` | *(required)* | qBittorrent's WebUI password (user `admin`), in single quotes. It becomes the password while qBittorrent has none; qBittorrent's image also logs in with it to set the port. Ignored with `GLUETUN_INCOMING_PORT=no`. |
| `PUID`, `PGID` | `1000` | The user and group that own qBittorrent's files. |
| `UMASK` | `002` | Permissions of the files qBittorrent creates. |
| `TZ` | `Etc/UTC` | qBittorrent's time zone. |
| `QBT_CONFIG_DIR` | `./qbittorrent` | Host folder for qBittorrent's settings and torrents (`/config` in its container). |
| `DOWNLOADS_DIR` | `./downloads` | Host folder for downloads (`/data` in its container). |
| `GLUETUN_INCOMING_PORT` | `yes` | qBittorrent's image takes the forwarded port from piavpn. Set `no` with `PORT_FORWARDING=false`. |
| `WEBUI_BIND` | `0.0.0.0` | Host address the WebUI is published on: IPv4 only. Your LAN address keeps it off other interfaces. |
| `VPN_SUBNET` | `172.29.0.0/24` | The two containers' Docker network. Must not overlap PIA's 10.0.0.0/8, your LAN or other Docker networks. |
| `SECRETS_DIR` | `./secrets` | Where the secret files are. |
| `VPN_IMAGE`, `QBT_IMAGE` | the published images | Images to run instead, such as a date tag (see "Upgrading and rolling back"). |

qBittorrent's image needs the WebUI password as an environment variable, so `docker inspect`
shows it on qBittorrent's container: keep `.env` readable only by you (`chmod 600 .env`).

qBittorrent's image learns the forwarded port from piavpn's control API on `127.0.0.1:8000`
(`GLUETUN_INCOMING_PORT=yes` in its service), then sets it, binds to the tunnel and turns UPnP
off. With `PORT_FORWARDING=false`, set `GLUETUN_INCOMING_PORT=no` in `.env`: without a port,
the image restarts the VPN every few minutes looking for one. With `no`, the image starts
qBittorrent without touching its settings and ignores `QBITTORRENT_WEBUI_PASSWORD`: on a new
install, log in with the temporary password in `docker compose logs qbittorrent` and set your
own under Options, WebUI.

**Other containers in the vpn container's network.** A container whose traffic should leave only
through the tunnel can join the vpn container's network, as qBittorrent does. Docker does not
let it publish ports of its own: publish them on the vpn service, on an IPv4 address as in the
example below, and list them in `INBOUND_PORTS` so the firewall lets the LAN in. Over IPv6,
Docker hides who connects, and `WEBUI_ALLOWED_CIDRS` would let everyone in. Nothing in this
network can open a connection to your LAN, so an app that must reach other machines at home does
not belong here. Containers in the network reach each other, and qBittorrent, on `localhost`.
PIA picks the forwarded port, never one of `INBOUND_PORTS`. If it picks another one that an app
listens on, the internet reaches the app: list every port the app opens, or have it listen on
`127.0.0.1`.

Give every such container `cap_drop: [NET_RAW]` (or `[ALL]` if the app runs without
capabilities) and `security_opt: [no-new-privileges:true]`. Do not add capabilities (`cap_add`), `privileged` or
`pid:`: a container that shares the vpn container's processes and has `SYS_PTRACE`, as some
debugging and monitoring images ask, can control piavpn itself. Docker gives each container
`NET_RAW` unless it is dropped, and with it a container can write frames to the network
directly, without passing piavpn's firewall. piavpn's egress filter drops the frames written
through packet sockets, and says so in the log and in `piavpn status`, but `NET_RAW` opens other
ways that no rule in the namespace can close. A container joined to another member (to
qBittorrent, say) is in the same network and needs the same. To check your running stack, run
`scripts/check-members.sh` from a clone of this repository, in the folder with your
`compose.yaml` (or give it the vpn container's name); it fails on any container in the
network that has `NET_RAW` or a capability Docker does not give by default, runs without
no-new-privileges or privileged, or shares a process namespace, and on any port published over
IPv6.

In `compose.override.yaml`, which Compose reads together with `compose.yaml` (add it to
`COMPOSE_FILE` if `.env` sets that), with `INBOUND_PORTS=9117` in `.env`:

```yaml
services:
  vpn:
    ports:
      - "${WEBUI_BIND:-0.0.0.0}:9117:9117"
  indexer:
    image: example/indexer:latest   # your app's image
    restart: unless-stopped
    network_mode: service:vpn
    cap_drop: [NET_RAW]             # required: see above
    security_opt: [no-new-privileges:true]
    depends_on:
      vpn:
        condition: service_healthy
        restart: true               # restarted with the vpn container, whose network it uses
```

After a host reboot Docker starts all these containers at once and ignores `depends_on`. piavpn
closes the network within a fraction of a second, but nothing makes the others wait for that. In
`compose.yaml` qBittorrent waits by itself, until piavpn's control API answers. Have your app
wait the same way: start it through a shell that waits, and then runs the image's own entrypoint
and command (`docker image inspect -f '{{.Config.Entrypoint}} {{.Config.Cmd}}' IMAGE` shows
them). For an image that has `wget`:

```yaml
    entrypoint:
      - /bin/sh
      - -c
      - |
        until wget -q -T 2 -O /dev/null http://127.0.0.1:8000/v1/vpn/status; do sleep 1; done
        exec /app/indexer --its-own-options   # the image's own entrypoint and command
```

With basic auth on the control API (below), `wget` takes its "Unauthorized" for a failure: use
`curl -s -o /dev/null -m 2`, as `compose.yaml` does, which accepts any answer. Do not set a CPU
limit below 1 (`cpus`) on the vpn service: it slows piavpn's start, and `piavpn check` warns
about it.

**Basic auth on the control API (optional).** The API can stop and restart the tunnel (never
open the network), and only containers sharing the vpn container's network reach it. If you
add containers there besides qBittorrent, keep them out of it with three lines in `.env`, then
`make secrets` (it copies the password into the secret file piavpn reads; run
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

## Moving from binhex/arch-qbittorrentvpn

binhex archived `arch-qbittorrentvpn` on 29 November 2026, and its images are removed on 1 March
2027. Here the VPN is a container of its own, and qBittorrent runs in binhex's
`arch-qbittorrent`: the same qBittorrent and the same folder layout, without the VPN. Your
qBittorrent folder carries over unchanged: settings, torrents, categories and WebUI password.
qBittorrent is bound to the tunnel again by itself, also if it was bound to `tun0` for OpenVPN.

What is different:

- PIA over WireGuard only. The WireGuard kernel module is required, and no container runs
  privileged.
- The PIA username and password are root-only files, not environment variables.
- No Privoxy and no SOCKS proxy. An app that used them can join the vpn container's network
  instead; see "Other containers in the vpn container's network" under Configuration.
- Nothing in the VPN's network can open a connection to your LAN: there is no
  `VPN_OUTPUT_PORTS`. The LAN reaches the WebUI and `INBOUND_PORTS`.
- DNS always goes through the tunnel, encrypted (Quad9 by default), whichever server a program
  asks.

**Before you start**, note from the old container:

- the host folders mounted at `/config` and `/data`;
- `PUID`, `PGID`, `UMASK` and `WEBUI_PORT`;
- `LAN_NETWORK` and `VPN_INPUT_PORTS`, if you set them;
- your region: the `Endpoint` line of `/config/wireguard/wg0.conf`, or the `remote` line of the
  `.ovpn` file in `/config/openvpn`;
- your PIA username and password (`VPN_USER` and `VPN_PASS`).

qBittorrent needs a WebUI password of your own (Options, WebUI, Authentication): the same one
goes into `.env`. If you never set one, set it now in the old container. Without one,
qBittorrent makes up a temporary password at every start. Then stop the old container and keep
a copy of its `/config` folder:

```sh
docker stop qbittorrentvpn                       # your container's name
sudo cp -a /path/to/config /path/to/config.bak
```

**Moving:**

```sh
git clone https://github.com/JustAFreud/arch-piavpn.git && cd arch-piavpn
cp .env.example .env && chmod 600 .env
make secrets                      # the PIA username and password from VPN_USER and VPN_PASS
```

In `.env`, with the values you noted:

```sh
QBT_CONFIG_DIR=/path/to/config    # the old /config folder, as it is
DOWNLOADS_DIR=/path/to/data       # the old /data folder, so torrents find their files
QBITTORRENT_WEBUI_PASSWORD='...'  # your WebUI password
PUID=1000                         # PUID, PGID and UMASK as before, so qBittorrent can
PGID=1000                         # still write its files
UMASK=000
WEBUI_PORT=8080                   # as before
PIA_REGIONS=nl_amsterdam          # your region; see below
```

Then start it:

```sh
docker compose run --rm vpn piavpn check
docker compose up -d
docker compose exec vpn piavpn regions
```

`piavpn regions` lists PIA's region ids with their names. Find your old region by its name: old
host names such as `nl-amsterdam.privacy.network` often differ from the id. binhex's default,
Netherlands, is `nl_amsterdam`. Put the id in `PIA_REGIONS`, with a second region as a fallback
if you like, and run `docker compose up -d` again. With ids PIA does not have, the gateway
keeps running and says so in `piavpn status`, so `piavpn regions` works before you have the
right one.

Within a minute, `piavpn status` shows a forwarded port, and qBittorrent listens on it, bound
to `wg0`. Log in to the WebUI with your usual password.

| Old setting | Here |
|---|---|
| `VPN_ENABLED`, `VPN_PROV`, `VPN_CLIENT`, `VPN_OPTIONS` | Not needed: always PIA over WireGuard. |
| `VPN_USER`, `VPN_PASS` | `make secrets` |
| `STRICT_PORT_FORWARD=yes` | `PORT_FORWARDING=true`, the default |
| `STRICT_PORT_FORWARD=no` | `PORT_FORWARDING=false` and `GLUETUN_INCOMING_PORT=no` |
| `USERSPACE_WIREGUARD` | Not supported: the WireGuard kernel module is required. |
| `LAN_NETWORK` | Usually not needed: the WebUI answers private addresses. To allow only those networks, as before, set `WEBUI_ALLOWED_CIDRS` to the same value. |
| `NAME_SERVERS` | `DNS_MODE`, `DNS_PROVIDER`, `DNS_UPSTREAMS` |
| `VPN_INPUT_PORTS` | `INBOUND_PORTS`, with the ports published on the vpn service |
| `VPN_OUTPUT_PORTS` | No equivalent. |
| `ENABLE_PRIVOXY`, `ENABLE_SOCKS`, `SOCKS_USER`, `SOCKS_PASS` | No equivalent. |
| `WEBUI_PORT`, `PUID`, `PGID`, `UMASK` | The same names and values in `.env` |
| `DEBUG=true` | Not needed: the default `LOG_LEVEL` logs what fails, and why. |
| `HEALTHCHECK_COMMAND`, `HEALTHCHECK_ACTION`, `HEALTHCHECK_HOSTNAME` | Not needed: piavpn checks the tunnel and reconnects by itself. |
| `ENABLE_STARTUP_SCRIPTS`, `STARTUP_SCRIPTS_MODE` | Not passed by `compose.yaml`: add them to the qbittorrent service's `environment` in `compose.override.yaml`. |
| Ports 8118, 9118 and 58946 | Remove them: peers reach qBittorrent on the forwarded port, through the tunnel. |
| `--privileged`, `--cap-add`, `--sysctl` | Remove them: `compose.yaml` sets what the vpn container needs. |
| `Endpoint` in `wg0.conf`, `remote` in the `.ovpn` file | `PIA_REGIONS` |

**Afterwards:**

- Delete `wireguard/` and `openvpn/` in the config folder: they hold your old WireGuard private
  key and, for OpenVPN, your PIA username and password in plain text. The old image's
  `supervisord.log` can go too.
- Once you are happy, delete the copy and the old container (`docker rm qbittorrentvpn`).
- To go back before 1 March 2027: `docker compose down`, put the copy back in place of the
  config folder, and start the old container.

## Managing the gateway

```sh
docker compose exec vpn piavpn status      # state, server, forwarded port, handshake, last error, what was blocked, memory
docker compose exec vpn piavpn reconnect   # move to another server of the region (the port changes)
docker compose exec vpn piavpn stop        # take the tunnel down; nothing leaves until "start"
docker compose exec vpn piavpn start       # connect again, to another server
docker compose exec vpn piavpn regions     # PIA's regions: which forward ports, which are in PIA_REGIONS
```

Requested reconnects are at most once a minute. A stop lasts until `start`, or until the
container restarts, or piavpn's worker process in it (after a crash): both connect again, to
the first region in `PIA_REGIONS` that works. If that is the region in use before, the server and
the forwarded port stay the same.

piavpn looks after itself: a lost tunnel is reconnected, a server whose port forwarding or DNS
keeps failing is left for another one, and a changed firewall or routing table is put back.
Docker's health status (`docker compose ps`) shows when something is wrong; the container does not
exit because of it, so qBittorrent keeps the kill switch. It exits only if it cannot install the
kill switch in the first place: Docker then takes the network away from qBittorrent too.

## Upgrading and rolling back

Note the image in use first, to roll back to: `docker compose images vpn`.

```sh
git pull                          # the compose file and documentation
scripts/verify-release.sh ghcr.io/justafreud/arch-piavpn:latest
                                  # checks the newest release; prints a VPN_IMAGE line
                                  # with its digest: put that line in .env
docker compose pull               # the newest images
docker compose up -d              # recreates what changed, qBittorrent with the vpn container
```

- **Pin the digest you verified** (the line the script prints). Without it, Compose runs
  whatever `latest` points to when it pulls: a signed release, normally, but a tag can be moved
  by whoever controls the registry account, and a digest cannot. Verifying needs cosign 3 or
  later ("Verifying the image").
- Images are tagged `latest`, by date (`20261211`, or `20261211.2` for a second release that
  day) and by commit (`sha-…`). A date tag is never moved by the release workflow.
- Releases follow every change to the image's code, and Arch Linux's weekly base image update
  (security updates included).

- piavpn returns to the same server and forwarded port after an upgrade: they are kept in the
  `state` volume. Only if it had moved to a later region in `PIA_REGIONS`, and an earlier one
  works again, does it go back to that one, with a new port.
- qBittorrent's network belongs to the vpn container, so it must restart whenever that
  container does. `docker compose up -d` (the whole project) and `docker compose restart vpn`
  see to it. Restarting or recreating the vpn container alone does not: `docker restart`,
  `docker compose up -d --force-recreate vpn`, or Watchtower, which updates one container at a
  time. Both services carry the label that tells Watchtower to skip them. If it happens, see
  `docs/troubleshooting.md` ("qBittorrent has no network").

If Compose stops with "required variable QBITTORRENT_WEBUI_PASSWORD is missing a value", the
`.env` is older than that setting: add the password you log in to the WebUI with.

If you used `QBT_PUSH` (piavpn setting the port itself with qBittorrent's API key): it is gone,
because qBittorrent's image sets the port. Take `compose.qbt-push.yaml` out of `COMPOSE_FILE`
in `.env` (Compose stops otherwise: the file no longer exists), set `GLUETUN_INCOMING_PORT=yes`
if you had set it to `no`, delete `secrets/qbt_api_key`, and delete the API key in qBittorrent's
WebUI (Options, WebUI). piavpn logs a warning while `QBT_PUSH` is still set.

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
later, set `VPN_IMAGE=ghcr.io/justafreud/arch-piavpn@sha256:...` in `.env`. The script does
this for you: it resolves the tag once, checks everything by that digest, and prints the line.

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
| `docs/maintenance.md` | Looking after the repository: nightly issues, dependency updates, failed checks and releases |
| `docs/decisions/` | Architecture decision records |
| `SECURITY.md` | How to report a vulnerability |

## License

GPL-3.0. See `LICENSE`.
