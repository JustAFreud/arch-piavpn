# Troubleshooting

Each entry: the **symptom**, how to **confirm** it, and the **fix**. Start with the built-in check,
which tests the configuration and the container setup and explains each problem:

```bash
docker compose run --rm vpn piavpn check
```

Once it runs, `docker compose exec vpn piavpn status` shows the tunnel's state, region, server
and last error.

## Configuration and secrets

### A secret file cannot be read ("permission denied")
- **Symptom:** the vpn container logs `PIA_PASSWORD_FILE: /run/secrets/pia_password: permission denied`.
- **Why:** the container drops every capability except `NET_ADMIN`, so even its root user can only
  read files owned by root. Compose passes secret files through with their host owner and mode.
- **Fix:** on the host, `make secrets`, or
  `sudo chown root:root secrets/* && sudo chmod 0400 secrets/*`.

### A secret file is "not found"
- **Confirm:** the `secrets:` section of `compose.yaml` names a file that exists on the host, and the
  service lists the secret.
- **Fix:** create the file, or correct the path in `compose.yaml`.

### "readable by other users on the host" warning
- The file works, but other host users can read your credentials. Run `chmod 0400` on it.

### "credentials must not be set in the environment"
- `PIA_USERNAME`, `PIA_PASSWORD` or `CONTROL_API_PASSWORD` was set as an environment
  variable. Anyone who can run `docker inspect` could read it. Remove the variable and put the value
  in the secret file instead.

### "unknown setting … is ignored" warning
- A variable with one of piavpn's prefixes is not a known setting, usually a typo
  (`PIA_REGION` for `PIA_REGIONS`). Compare it with the configuration table in the README.

### "QBT_PUSH is no longer used" warning
- piavpn no longer sets qBittorrent's port itself; qBittorrent's image does, from the control
  API. Follow the README's "Upgrading and rolling back": remove `QBT_PUSH` and
  `compose.qbt-push.yaml`, and set `GLUETUN_INCOMING_PORT=yes` if it was `no`.

## Container setup

### "NET_ADMIN is missing"
- The `vpn` service needs `cap_add: [NET_ADMIN]` to manage its firewall, routes and tunnel. Use the
  provided `compose.yaml`, which also drops every other capability.

### "more privileges than it needs" warning
- The container runs with `privileged: true` or extra capabilities. It works, but a compromise would
  give more power. Use `cap_drop: [ALL]` and `cap_add: [NET_ADMIN]`.

### A sysctl "must be" a value
- The `sysctls:` section of the `vpn` service is missing or changed. Restore it from the provided
  `compose.yaml`; these settings exist only inside the container's network namespace and do not
  affect the host.

### "the WireGuard kernel module does not appear to be loaded"
- **Confirm:** on the host, `lsmod | grep wireguard` prints nothing.
- **Fix:** on the host, `sudo modprobe wireguard`, and make it permanent with
  `echo wireguard | sudo tee /etc/modules-load.d/wireguard.conf`. Linux 5.6 or newer is required.
  Some kernels build WireGuard in; then this warning can be ignored if the tunnel comes up.

### "the container network … overlaps PIA's 10.0.0.0/8"
- **Why:** PIA uses `10.x` addresses inside the tunnel; overlapping routes would misdirect traffic.
- **Fix:** set `VPN_SUBNET` in `.env` to a range outside `10.0.0.0/8` (default `172.29.0.0/24`), then
  `docker compose down && docker compose up -d`. Pick a range no other Docker network or LAN uses.

### "… not only to piavpn's forwarder" warning
- The `vpn` service lacks `dns: [127.0.0.1]`, or lists another server beside it, or something in
  the vpn container's network edited `/etc/resolv.conf` (containers sharing the network share the
  file). The firewall still sends every query to piavpn's forwarder. But should the firewall be
  missing, Docker's resolver would forward to the host's resolvers, and if the host's resolver is
  on loopback (systemd-resolved) it does so from the host's network, where the kill switch cannot
  see it.
- **Fix:** set `dns: [127.0.0.1]`, and nothing else, on the `vpn` service as in the provided
  `compose.yaml`, then `docker compose up -d --force-recreate`. Check with
  `docker compose exec vpn grep ExtServers /etc/resolv.conf`: it shows `[127.0.0.1]`.

### "the container may use only … of a CPU" warning
- **Cause:** a CPU limit (`cpus` or `deploy.resources.limits.cpus`) on the vpn service. After a
  host reboot Docker starts all containers in the vpn network at once. With little CPU time,
  piavpn may close the network only after another container has sent its first packets.
- **Fix:** remove the limit, or set it to 1 or more, then `docker compose up -d`. piavpn uses
  little CPU; WireGuard's own work is done by the kernel, outside the limit.

### "no eth0 interface"
- The `vpn` service was started with `network_mode: host` or without a network. Use the provided
  `compose.yaml`; the firewall and routes must live in the container's own namespace.

## WebUI

### The WebUI does not load
- **Confirm:** `docker compose ps`. qBittorrent starts only once the vpn container is healthy;
  if it is not, start with `piavpn status` and the sections below.
- The WebUI is published by the **vpn** service: qBittorrent has the vpn container's network,
  so its own service cannot publish ports. Compose refuses with "conflicting options: port
  publishing and the container type network mode".
- `WEBUI_PORT` must equal qBittorrent's own WebUI port (Options, WebUI). If you changed it in
  qBittorrent, set `WEBUI_PORT` to match and run `docker compose up -d`.
- `WEBUI_BIND` is the host address it is published on: `127.0.0.1` makes it reachable from
  the host only. It must be IPv4. Docker passes on a connection made over IPv6 as if it came
  from the vpn network's gateway, so `WEBUI_ALLOWED_CIDRS` could not limit who connects.
- The browser's address must be in one of the networks of `WEBUI_ALLOWED_CIDRS`: by default the
  private ranges and `100.64.0.0/10` (Tailscale and other home VPNs). From an internet address,
  through a port opened on your router, the page only times out: add that address, or `0.0.0.0/0`
  for any (then the WebUI's password is all that protects it). Connections from the Docker host itself may arrive from the vpn network's gateway (the first
  address of `VPN_SUBNET`).
- If the vpn container was restarted or recreated on its own, see "qBittorrent has no network"
  under Updates and restarts.

### "required variable QBITTORRENT_WEBUI_PASSWORD is missing a value"
- Compose stops before starting anything: `.env` has no WebUI password, or is older than this
  setting.
- **Fix:** add `QBITTORRENT_WEBUI_PASSWORD='...'` to `.env`, in single quotes: the password you
  log in to the WebUI with, or, for a new install, the one you want.

### The WebUI refuses the password
- `QBITTORRENT_WEBUI_PASSWORD` sets the password only while qBittorrent has none. Once it has
  one (from the first start, the WebUI, or a folder brought over from another container), that
  one counts. Change it in the WebUI, and keep `.env` the same.
- Unquoted in `.env`, Compose reads `$NAME` in the password as a variable and drops everything
  after ` #`. Use single quotes.
- With `GLUETUN_INCOMING_PORT=no`, qBittorrent's image ignores the setting: a new install has a
  temporary password, in `docker compose logs qbittorrent`, until you set one under Options,
  WebUI.
- After five wrong attempts qBittorrent bans the address for an hour (Options, WebUI).
  `docker compose restart qbittorrent` lifts the ban.
- **Forgotten password:** `docker compose stop qbittorrent`, delete the lines containing
  `Password_PBKDF2` from `qBittorrent/config/qBittorrent.conf` in `QBT_CONFIG_DIR`, then
  `docker compose start qbittorrent`. qBittorrent then makes up a temporary password:
  `docker compose logs qbittorrent | grep "temporary password"`. Log in with it and set yours,
  the one in `.env`, under Options, WebUI.

### "Unauthorized" (HTTP 401) in the browser
- qBittorrent checks each request's `Host` header against its own port and the names it knows.
  It answers 401 when reached on another port (published as `9090:8080`, say) or under a name it
  does not know (through a reverse proxy).
- **Fix:** publish the same port on both sides, as `compose.yaml` does. Or add the name under
  qBittorrent's Options, WebUI, "Server domains", or turn off "Enable Host header validation"
  there. A reverse proxy should pass the original `Host` header.

## Kill switch

### `piavpn status` shows "blocked: N outgoing packets dropped"
- These are packets that routing would have sent out of `eth0`, and the firewall dropped:
  - to the Docker network or the Docker host;
  - from a socket bound to `eth0`;
  - with a mark the program was not allowed to set.

  The lines below list where the most of them were going (TCP and UDP, the last hour).
- Traffic for the internet or your LAN never gets this far. While connected it goes into the
  tunnel. While the tunnel is down there is no route at all: programs get "network unreachable"
  before the firewall sees anything, and names do not resolve. So `0` is normal, also while
  `STOPPED`.
- qBittorrent, with the settings it gets from piavpn, sends none of these. A count means a
  program in the namespace tried to reach the Docker host directly or to get around the tunnel,
  for example another container with `network_mode: service:vpn`. It could not, but find out
  which one did.

### "closing the network failed; retrying"
- piavpn could not install one of the kill switch's two layers, so it does nothing else and
  retries every 5 seconds. The layer that is in place keeps traffic in meanwhile. If the
  firewall is the one missing (the error starts `firewall:`), piavpn exits after the third try:
  next section. The container is not healthy, so `docker compose up` does not start qBittorrent.
- **Confirm:** the error after `err=` in the log, and the same section.

### "cannot install the firewall: exiting"
- The routing alone keeps traffic from the internet, but not from the Docker network and host, nor
  from what they answer for (on a host with proxy ARP, a program that binds its socket to eth0
  gets out). So piavpn does not keep running like this. When it exits, Docker removes the network
  interface that qBittorrent shares, and restarts the container, which tries again.
- **Confirm:** the error after `err=` in the log. `firewall:` errors from `nft` usually mean the
  host kernel lacks nftables support (the `nf_tables` module).
- **Fix:** on the host, `sudo modprobe nf_tables`, and make it permanent, or a reboot brings the
  problem back: `echo nf_tables | sudo tee /etc/modules-load.d/nf_tables.conf`. The vpn container
  then starts by itself. If qBittorrent was running, it is still in the old network, without an
  interface: `docker compose up -d --force-recreate qbittorrent`.

### "cannot close the network: exiting"
- Neither layer of the kill switch could be installed, so the namespace would be open. piavpn
  exits instead of running in it. Docker then removes the namespace's network interface, so
  qBittorrent has no network either, and restarts the container, which exits again.
- **Confirm:** the error after `err=` in the log. `operation not permitted` in both the routing
  and the firewall error means the container lacks `NET_ADMIN`.
- **Fix:** keep `cap_add: [NET_ADMIN]` in the vpn service of `compose.yaml`, then
  `docker compose up -d`.

### "dropped frames written directly to eth0, around the kill switch"
- A container in the vpn container's network has `NET_RAW` and used it to write frames to the
  network directly, around the firewall. piavpn's egress filter dropped them (`frames` in the
  log line; `piavpn status` shows the total). Nothing left, but the container could try other
  ways that need `NET_RAW`.
- **Fix:** give every container with `network_mode: service:vpn` `cap_drop: [NET_RAW]` and
  `security_opt: [no-new-privileges:true]`, then `docker compose up -d`;
  `scripts/check-members.sh`, run next to your `compose.yaml`, checks them. If none should send such frames, find out why one did: it may be compromised.

### "this kernel cannot load the egress filter" warning
- The host's kernel has no netdev egress hook (Linux before 5.16) or no route realms
  (`CONFIG_IP_ROUTE_CLASSID`), so frames that a container with `NET_RAW` writes to the network
  directly are not dropped. The firewall and routing work as before.
- **Fix:** keep `NET_RAW` from every container in the vpn container's network (README), or run
  on a newer kernel. `err=` says what nft refused.

### "firewall drift detected; restoring it", "routing drift detected; restoring it" or "egress filter drift detected; restoring it"
- Something changed piavpn's firewall table, routing rules, egress filter, or a route that could
  get around the tunnel (in the local, main or tunnel table). Only a process with `NET_ADMIN` in
  the vpn container can do that (qBittorrent cannot), so this means someone ran `nft` or `ip`
  inside the container, or another tool shares its network namespace with extra privileges.
- piavpn restores them within 30 seconds; meanwhile the other layer still blocks traffic (the
  firewall without the routing, or the routing without the firewall).
- **Confirm:** the `problems` field of the log line names what changed.
- **Fix:** find what changed it (`docker exec` sessions, other containers using
  `network_mode: service:vpn` with `NET_ADMIN`). Repeated drift with no explanation should be
  reported as a security issue (see `SECURITY.md`).

### Unhealthy: "the watchdog cannot restore the kill switch"
- The watchdog found the firewall, egress filter or routing changed, and re-applying it failed;
  the message ends with the error. It is cleared as soon as a round needs no repair.
- `the table has the "owner" flag` or `Operation not permitted` from nft: another process with
  `NET_ADMIN` holds a table named `piavpn` and keeps it open, so piavpn cannot replace it.
- **Confirm:** `docker compose exec vpn nft list table inet piavpn` shows `flags owner`;
  `docker compose exec vpn ps` shows the process holding it.
- **Fix:** as for drift (above): find what has `NET_ADMIN` in the vpn container, stop it, and
  restart the vpn container. Report it as a security issue if it has no explanation.

### The container is unhealthy and `docker inspect` shows a firewall or routing problem
- `piavpn health` checks the live firewall and routing against the kill switch's rules. Run
  `docker compose exec vpn piavpn health` to see the problem, and look for drift messages in the
  log. Restarting the vpn container reinstalls both from scratch.

## Tunnel

`piavpn status` shows the state (`CONNECTING`, `CONNECTED`, `RECONNECTING`, `AUTH_FAILED`,
`STOPPED`, `CONFIG_ERROR`) and the last error. While the state is not `CONNECTED` the container
is unhealthy and qBittorrent waits; the kill switch keeps everything in meanwhile.

### "PIA refused the username or password" (state `AUTH_FAILED`)
- The token request was refused. piavpn tries again only every 30-60 minutes, so repeated
  attempts do not lock the account.
- **Confirm:** log in at privateinternetaccess.com with the same username (it starts with `p`)
  and password.
- **Fix:** correct the secret files (`make secrets`), then `docker compose restart vpn`.
- The same message as `port error`, while the state is still `CONNECTED`: piavpn had to log in
  again to get a port, and the password no longer works. The fix is the same.

### "connection attempt failed" for each region, then "every region failed; waiting before the next round"
- No region in `PIA_REGIONS` could be connected. piavpn keeps trying, waiting longer after each
  round (30 s up to 15 minutes).
- **Confirm:** the `err` field says which step failed:
  - `getting the server list`: PIA's list server or the DoH servers are unreachable from the
    host. Check the host's internet connection and that outbound HTTPS (443) is allowed.
  - `none of PIA_REGIONS is online with port forwarding`: a typo in a region id, or regions
    without port forwarding (most US regions). The warning "PIA_REGIONS lists regions PIA
    does not have" names unknown ids. With `PORT_FORWARDING=false` the message is `none of
    PIA_REGIONS is online`, and regions without port forwarding are used too.
  - `addKey` with a 5xx status: the server is busy or down; the next region is tried at once.
  - `no WireGuard handshake within 20s (is UDP to the server blocked?)`: the server registered
    the key, but WireGuard's UDP packets do not get through. Check that the host's firewall
    and router allow outbound UDP to port 1337.
- **Fix:** as above. `docker compose restart vpn` starts over from the first region at once.

### "using the cached server list; PIA's list server is unreachable"
- The list could not be fetched; a copy verified within the last 7 days is used instead. This
  is harmless unless it persists for days: after 7 days without a fresh list piavpn cannot
  connect. Check the host's access to `serverlist.piaservers.net`.

### "server list signature is invalid" or "certificate signed by unknown authority"
- piavpn checks PIA's server list against PIA's signing key, and each server's certificate
  against PIA's CA. Both are pinned in the image (`assets/`). No other CA is trusted for PIA's
  servers.
- `certificate signed by unknown authority` for `addKey`, `getSignature` or `bindPort`, on every
  server: PIA has probably changed its CA; a newer image follows. On one server only: piavpn
  tries another.
- `server list signature is invalid: not signed by PIA's key`: piavpn ignores the list and uses
  its last verified copy (see above). Either PIA changed its key, which affects every user and
  needs a newer image, or something on the way altered the list.
- `x509: certificate signed by unknown authority` when requesting a token or a DNS lookup: a
  proxy or firewall on the host's network intercepts TLS. piavpn never accepts that; exempt the
  host from TLS inspection.
- `make live` (on a development machine) checks the pinned key and CA against PIA's servers.

### "no WireGuard handshake for too long; reconnecting" or "the tunnel lost its peer; reconnecting"
- The connection to the server died (server restart, network change on the host). piavpn
  reconnects on its own, to the same region first. Occasional reconnects are normal; constant
  ones point at an unstable host connection, or a lower `WG_MTU` may help (try 1380).

### "... ; reconnecting to another server" (no forwarded port, port not renewed, DNS failing)
- piavpn left a server that connected but kept failing: no forwarded port within 10 minutes,
  a port not renewed for 20, or DNS failing for 5. The log line names the reason, the region
  and the server left. Nothing needs doing if the next server works.
- It happens at most every 30 minutes. If it repeats every half hour, the fault is not one
  server's: see "no forwarded port yet" and "Names do not resolve" below for the causes
  (PIA's port service, the DNS provider, `DNS_UPSTREAMS`).

### Slow speeds
- **A forwarded port first:** `piavpn status` should show a `port`, and qBittorrent's listening
  port should match it. Without one, peers cannot connect to you, only you to them.
- **The region:** a region close to you, with port forwarding, is usually fastest.
  `piavpn reconnect` moves to another server of the same region.
- **Stalls on large transfers,** or uploads far slower than downloads: lower `WG_MTU` (1380,
  then 1280) and `docker compose up -d`.
- WireGuard runs in the host's kernel and costs little CPU; `docker stats` shows whether the
  host is the limit. DNS settings do not affect transfer speed.

### piavpn's memory keeps growing
- The last line of `piavpn status` shows piavpn's goroutines, heap and open files. They stay
  roughly level however long it runs (the nightly soak test checks this over 5 hours of
  faults). If they keep climbing, report it with a few `piavpn status` readings hours apart
  and the log; restarting the vpn container (`docker compose restart vpn`) clears it meanwhile.

### "the core exited" and "restarting the core"
- piavpn's worker process stopped unexpectedly and the parent restarted it; the firewall stayed
  closed meanwhile. A one-off restart recovers by itself. If it repeats, report it with the log
  lines before "the core exited" (see `SECURITY.md` if it looks like an attack).

### "TEST BUILD: this piavpn trusts the fake PIA of the end-to-end tests"
- The image is a test build (`make test-image`), which trusts the test suite's keys instead of
  PIA's. Never run it for real: use the published image (`ghcr.io/justafreud/arch-piavpn`) or
  `make image`.

### "ignoring the state file; it is rebuilt as piavpn runs"
- `/state/state.json` could not be read (damaged, for example after the disk filled up). It
  holds only what can be fetched again, so piavpn carries on: it looks up PIA's addresses again
  and, with port forwarding, gets a new port. Nothing needs doing unless it repeats, in which case check
  free space on the Docker host.

## Port forwarding

`piavpn status` shows the port, when it was last bound and when it expires, plus a `port error`
line while it fails. Port-forwarding failures never take the tunnel down; they are retried every
30 s to 5 min.

### "no forwarded port yet" (health)
- Right after connecting this is normal for a few seconds.
- If it stays, read `port error` in `piavpn status`:
  - `getSignature ... HTTP 401` or `403`: the token was rejected; piavpn gets a new one and
    retries. If it repeats, check that the account still has an active subscription.
  - `getSignature ... HTTP 5xx` or a timeout: PIA's port-forwarding service on that server is
    down. piavpn keeps retrying, and after 10 minutes without a port moves to another server
    of the region by itself (qBittorrent's image may ask for that sooner); `piavpn reconnect`
    does it at once.
  - `PIA gave an unusable port: port N is used inside the gateway`: PIA handed out a port that
    is your `WEBUI_PORT`, 8000, or one of `INBOUND_PORTS`. It is never opened; piavpn asks
    for another one by itself.

### "port N was last bound at ..." (health)
- Binding has failed for over 20 minutes, so PIA has probably dropped the port.
- `PIA refused to bind the port: ...` (for example an expired payload): the lease is dropped and
  a new port is requested on the next try. Nothing needs doing.
- A timeout: the tunnel may be passing handshakes but not traffic. At 20 minutes piavpn moves
  to another server by itself.

### The port changed
- Expected after reconnecting to another server (PIA ports belong to a server), about a week
  before a lease expires (every ~2 months), or after PIA refused the old lease.
- A restart reconnects to the same server when it can, and keeps the port. After a failover to a
  later region in `PIA_REGIONS`, it tries the first region again, which gives a new port.
- To start over with a new port, `piavpn reconnect` (another server, so a new port).

## DNS

### Names do not resolve, or "DNS: ... SERVFAIL" (health)
- **Confirm:** `docker compose exec vpn piavpn status` shows `CONNECTED`. The health message
  ("DNS answers SERVFAIL: the DNS upstream cannot be reached through the tunnel") or the log
  line "DNS: the upstream did not answer; queries get SERVFAIL" (at most once a minute, with a
  count) shows the forwarder is up but its upstream does not answer.
- While the tunnel is not `CONNECTED`, every query gets SERVFAIL on purpose: there is no
  fallback outside the tunnel. Fix the tunnel first.
- After 5 minutes of failures piavpn moves to another server by itself (at most every 30
  minutes); `piavpn reconnect` does that at once.
- With `DNS_MODE=doh` (default): the provider may be unreachable from this PIA server, or down.
  If another server does not help, try another `DNS_PROVIDER` (`cloudflare`, `mullvad`).
- With `DNS_MODE=pia`: PIA's resolvers on this server are failing; `piavpn reconnect`, or use
  `doh`.
- With `DNS_PROVIDER=custom`: check the addresses (and, for DoH, the path and TLS name) in
  `DNS_UPSTREAMS`.

### "cannot hold piavpn's own ports"
- Another program in the shared network namespace took 127.0.0.1:53 (DNS) or 127.0.0.1:8000
  (the control API) before piavpn started: a container given `network_mode: service:vpn` that
  runs a DNS server or listens on 8000. piavpn keeps the network closed, stays unhealthy, and
  retries every 5 s; the program receives nothing meanwhile (the firewall gives these ports'
  traffic only to piavpn's own sockets).
- **Confirm:** `docker compose exec vpn ss -lntu` lists the port; piavpn's log shows which one
  in the error.
- **Fix:** stop that container or move its server to another port; piavpn takes the port
  within 5 s. A container that keeps trying to take piavpn's ports should be treated as hostile:
  report it as a security issue if it has no explanation.

### "DNS forwarder: cannot listen; retrying" or "control API: cannot listen; retrying"
- piavpn's core could not use the socket the parent holds for it, which should not happen.
  It retries every 30 s; restart the vpn container, and report it (with the log) if it stays.

### A program in qBittorrent's container uses its own DNS server
- It still goes through the forwarder: the firewall redirects every port-53 query to it,
  Docker's resolver's included. DNS over HTTPS or TLS to a server of its own choosing is
  ordinary encrypted traffic, which goes through the tunnel like everything else.
- Container names (Docker's DNS) do not resolve in this network. Nothing in it may reach the
  Docker network anyway; containers sharing it reach each other on `localhost`.

## Control API and commands

### qBittorrent never gets the port
- **Confirm:** `piavpn status` shows a port. From qBittorrent's container,
  `docker compose exec qbittorrent curl -s http://127.0.0.1:8000/v1/portforward` shows the
  same one, and qBittorrent's log has lines from its port script ("Retrieved forwarded port").
- `{"port":0}`: no port yet; see "no forwarded port yet" above.
- `Unauthorized`: basic auth is on, and qBittorrent's service does not send the same credentials
  (`GLUETUN_CONTROL_SERVER_USERNAME` and `_PASSWORD`). The vpn log says "control API: refused
  requests with wrong or missing credentials". With `compose.control-api-auth.yaml`, both come
  from `.env`: run `make secrets` after changing `CONTROL_API_PASSWORD` (it copies it into the
  file piavpn reads), then `docker compose up -d`.
- Nothing answers: `GLUETUN_INCOMING_PORT` must be `yes` in qBittorrent's service, and it must
  share the vpn container's network (`network_mode: service:vpn`). The vpn log shows "control
  API listening" at start.
- qBittorrent's image gives up after about 10 minutes without a port and starts unconfigured.
  The vpn container's health check waits for the port, so this happens only if port forwarding
  keeps failing; restart qBittorrent once the port is there.

### The tunnel is `STOPPED` and nobody ran `piavpn stop`
- **Confirm:** the vpn log says who asked: "control API: stop requested" (qBittorrent's image,
  through the API) or "command: stop" (the CLI).
- qBittorrent's image restarts the VPN when it gets no usable port: `stopped`, then 5 s later
  `running`. If it stopped in between (a container restart, say), it starts the VPN again when
  it next starts.
- **Fix:** `docker compose exec vpn piavpn start`. Restarting the vpn container also starts it.

### "control API: stop requested" every few minutes
- qBittorrent's image restarts the VPN, about every 5 minutes, because it gets no usable port.
- With `PORT_FORWARDING=false` there is never a port: set `GLUETUN_INCOMING_PORT=no` in `.env`
  (qBittorrent's service), then `docker compose up -d`.
- Otherwise port forwarding is failing: see "Port forwarding" above.

### `piavpn reconnect`, `stop`, `start` or `regions`: "cannot reach the gateway"
- These talk to the running gateway, so they work only inside the vpn container, while it runs:
  `docker compose exec vpn piavpn ...`.
- While the setup checks fail (`CONFIG_ERROR`) the gateway does not run them; fix the setup
  first (`piavpn check`).

### "control API: no answer on 127.0.0.1:8000" or "control API: answered HTTP ..." (health)
- The health check asks the control API for the VPN's status, with its credentials if basic
  auth is on, and needs an answer within 3 s. No answer: the core is not serving (see the log;
  the parent restarts a core that exits). HTTP 401: the password file changed since the vpn
  container started; restart it.
- qBittorrent's WebUI cannot use port 8000 either: piavpn holds it. Move the WebUI to another
  port (`WEBUI_PORT` must match qBittorrent's own setting).

### "waiting before the requested connection; they are at least a minute apart"
- Normal after two reconnects (or a stop and a start) within a minute: the second waits, so a
  client looping stop/start cannot churn through PIA's servers.

## Updates and restarts

### qBittorrent has no network after the vpn container restarted or was recreated
- **Symptom:** the WebUI does not load and qBittorrent has no connections, while
  `piavpn status` says `CONNECTED`.
- **Confirm:** `docker compose exec qbittorrent ls /sys/class/net` shows no `eth0`.
- **Why:** qBittorrent joins the vpn container's network when it starts. The vpn container can
  get a new network without qBittorrent being restarted:
  - Docker restarts it by itself (its restart policy, or `docker restart`);
  - it is recreated on its own (`docker compose up -d --force-recreate vpn`, Watchtower).

  qBittorrent then stays in the old network, which has kept its firewall. Nothing leaks, but
  nothing gets through either.
- **Fix:** `docker compose up -d --force-recreate qbittorrent`.
- **To avoid it:** apply changes with `docker compose up -d` for the whole project, and restart
  with `docker compose restart vpn`. Both restart qBittorrent too. A host reboot is fine: Docker
  starts the vpn container and qBittorrent together, and qBittorrent joins the new network.
  Docker does not wait for the vpn container to be healthy then, so qBittorrent waits by itself
  (next section), and closing the network is the first thing piavpn does. A nightly test restarts
  Docker to check both (`docs/decisions/0002-shared-network-namespace.md`).

### qBittorrent's log stops at "waiting for piavpn (the vpn service) to close the network"
- **Cause:** qBittorrent starts only once piavpn's control API answers, and it does not. Either
  piavpn is not that far (`docker compose logs vpn` says why: a failed setup check, or a firewall
  that cannot be installed), or qBittorrent is in the network of an earlier vpn container (the
  section above).
- **Fix:** fix what the vpn container's log reports; qBittorrent then starts by itself. If the
  vpn container is healthy, `docker compose up -d --force-recreate qbittorrent`.
- **With another image in `QBT_IMAGE`:** the `command` in `compose.yaml` ends with the start
  command of `binhex/arch-qbittorrent`. Another image needs its own there.

### Rolling back an upgrade
- Set `VPN_IMAGE` in `.env` to the image that worked (`docker compose images` lists the current
  one; `docker image ls` the others), then `docker compose up -d`.
- qBittorrent's image is pinned by digest in `compose.yaml`. To roll it back too, check out the
  earlier `compose.yaml` (`git log -- compose.yaml`).
- An older piavpn ignores a state file it does not understand. The forwarded port may then
  change once.
