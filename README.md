# arch-piavpn

A VPN gateway container, built on Arch Linux, that connects to
[Private Internet Access](https://www.privateinternetaccess.com/) over WireGuard and provides the
network for a [qBittorrent](https://github.com/binhex/arch-qbittorrent) container.

- **Kill switch:** traffic leaves only through the tunnel; if the tunnel is down, nothing leaves.
- **Port forwarding:** obtains a PIA forwarded port, keeps it alive, and tells qBittorrent
  whenever it changes.
- **Private DNS:** all DNS goes through the tunnel to an encrypted resolver (Quad9 by default).
- **Hardened:** read-only filesystem, a single Linux capability (`NET_ADMIN`), credentials as
  Docker secrets.

> **Status: under development.** It is not usable yet. Progress is tracked by milestone; see
> `docs/` for the design and `docs/decisions/` for the reasoning behind it.

## Documentation

| Document | Contents |
|---|---|
| `docs/development.md` | Development environment, everyday commands |
| `docs/decisions/` | Architecture decision records |
| `SECURITY.md` | How to report a vulnerability |

User documentation (quick start, configuration, troubleshooting) is added as features land.

## License

GPL-3.0. See `LICENSE`.
