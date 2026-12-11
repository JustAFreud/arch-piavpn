// Package api serves piavpn's two local control interfaces.
//
//   - The control API on 127.0.0.1:8000, compatible with gluetun's: it is
//     how qBittorrent's image (GLUETUN_INCOMING_PORT=yes) learns the
//     forwarded port, and how it restarts the VPN when no usable port
//     comes. Only processes in the gateway's network namespace can reach
//     it; basic auth is optional. See docs/decisions/0003-port-sync-api.md.
//   - The command socket /run/piavpn/ctl.sock, for the CLI ("piavpn stop",
//     "start", "reconnect", "regions"). It is in the vpn container's own
//     /run, which qBittorrent's container does not share, and only root
//     can open it.
//
// Both are plain net/http with exact routes, small size limits and short
// timeouts: their clients are local scripts sending tiny requests, so
// anything else is refused early.
package api
