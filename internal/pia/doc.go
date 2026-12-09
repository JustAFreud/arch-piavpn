// Package pia talks to Private Internet Access: the signed server list, the
// login token and WireGuard key registration (addKey).
//
// Trust: the server list is accepted only with a valid signature from PIA's
// pinned key, and the WireGuard servers' API only with PIA's pinned CA (see
// the assets package). Everything PIA sends is still validated field by
// field, with size limits, as if it were hostile.
package pia
