// Package netcfg sets up the container's policy routing with netlink, so
// that routing itself fails closed: anything not explicitly sent elsewhere
// goes to table 51820, which leads only into the tunnel and otherwise ends
// in an unreachable route.
//
// The WireGuard interface and its route are added by the tunnel code; this
// package owns the rules and the table's permanent unreachable default.
package netcfg
