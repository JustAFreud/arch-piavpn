# Troubleshooting

Each entry: the **symptom**, how to **confirm** it, and the **fix**. Start with the built-in check,
which tests the configuration and the container setup and explains each problem:

```bash
docker compose run --rm vpn piavpn check
```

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
- `PIA_USERNAME`, `PIA_PASSWORD`, `CONTROL_API_PASSWORD` or `QBT_API_KEY` was set as an environment
  variable. Anyone who can run `docker inspect` could read it. Remove the variable and put the value
  in the secret file instead.

### "unknown setting … is ignored" warning
- A variable with one of piavpn's prefixes is not a known setting, usually a typo
  (`PIA_REGION` for `PIA_REGIONS`). Compare it with the configuration table in the README.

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

### "no eth0 interface"
- The `vpn` service was started with `network_mode: host` or without a network. Use the provided
  `compose.yaml`; the firewall and routes must live in the container's own namespace.

## Kill switch

### "closing the network failed; retrying"
- piavpn could not install its firewall or routing, so it installs nothing else and keeps
  retrying every 5 seconds. Nothing leaves the container meanwhile, and the container reports
  unhealthy, so qBittorrent does not start.
- **Confirm:** the error after `err=` in the log. `nft` errors usually mean the host kernel lacks
  nftables support (`nf_tables` module); netlink errors usually mean `NET_ADMIN` is missing.
- **Fix:** on the host, `sudo modprobe nf_tables`, and check the `cap_add` section of `compose.yaml`.

### "firewall drift detected; restoring it" or "routing drift detected; restoring it"
- Something changed piavpn's firewall table or routing rules. Only a process with `NET_ADMIN` in
  the vpn container can do that (qBittorrent cannot), so this means someone ran `nft` or `ip`
  inside the container, or another tool shares its network namespace with extra privileges.
- piavpn restores them within 30 seconds; meanwhile the other layer still blocks traffic (the
  firewall without the routing, or the routing without the firewall).
- **Confirm:** the `problems` field of the log line names what changed.
- **Fix:** find what changed it (`docker exec` sessions, other containers using
  `network_mode: service:vpn` with `NET_ADMIN`). Repeated drift with no explanation should be
  reported as a security issue (see `SECURITY.md`).

### The container is unhealthy and `docker inspect` shows a firewall or routing problem
- `piavpn health` checks the live firewall and routing against the kill switch's rules. Run
  `docker compose exec vpn piavpn health` to see the problem, and look for drift messages in the
  log. Restarting the vpn container reinstalls both from scratch.
