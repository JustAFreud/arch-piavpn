// Package netcfg sets up the container's policy routing with netlink, so
// that routing itself fails closed: anything not explicitly sent elsewhere
// goes to table 51820, which leads only into the tunnel and otherwise ends
// in an unreachable route.
//
// The rules and the table's unreachable default are permanent (routing.go).
// The WireGuard interface and its route come and go with the tunnel
// (wireguard.go).
package netcfg
