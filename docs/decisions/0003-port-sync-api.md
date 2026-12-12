# 0003: gluetun-compatible control API, optional direct push

**Status:** Accepted

## Context
qBittorrent must learn the forwarded port whenever it changes. `binhex/arch-qbittorrent`
already polls gluetun's control API (`GLUETUN_INCOMING_PORT=yes`) and then sets the port, binds
to the VPN interface and disables UPnP itself.

## Decision
Serve the same public interface on `127.0.0.1:8000`: `GET/PUT /v1/vpn/status`,
`GET /v1/portforward`, `GET /v1/openvpn/portforwarded`, `GET /v1/publicip/ip`.
Also offer an optional direct push (`QBT_PUSH=true`, off by default) that sets the port through
qBittorrent's API using a qBittorrent 5.2+ API key.

## Alternatives considered
- **Direct push only.** Works with any qBittorrent image, but the VPN container would always hold
  qBittorrent credentials, and it duplicates logic the client image already has.
- **Shared file with the port.** Not consumed by the client image.

## Consequences
- By default the VPN container holds no qBittorrent credentials.
- The interface is a de-facto standard, also used by other tools.
- The client's behaviour is an external contract: covered by fixture tests and a nightly
  compatibility run against the newest client image. The direct push is the fallback if the
  client ever changes.
- Contract details: the interface is named `wg0` and lives for the container's lifetime; basic
  auth passwords must be alphanumeric; 401 bodies start with `Unauthorized`; a port of 0 means
  "none yet".
- The client also *writes*: with no usable port for a while, it restarts the VPN with `PUT
  stopped`, then `PUT running` 5 s later. piavpn treats the pair as a reconnect to another
  server (a server whose port forwarding fails is the likely cause), never loses it if busy in
  between, and spaces such reconnects at least a minute apart.
- `GET /v1/publicip/ip` answers with the region only: finding the exit address would need an
  outside service. The client only logs it.

## Update (2026-12)
The direct push (`QBT_PUSH`) was removed. The client image's port sync has proved reliable once
it can log in (`QBITTORRENT_WEBUI_PASSWORD`), and the nightly compatibility run reports any
change to it. So the VPN container now never holds qBittorrent credentials. If the client ever
stops reading the control API, a push can be brought back from git history.
