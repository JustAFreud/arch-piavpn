package pia

import (
	"fmt"
	"net/netip"
)

// notGlobal are the IPv4 ranges that are not addresses on the internet:
// IANA's special-purpose ranges that are not globally reachable (RFC 6890
// and its updates), multicast, and the reserved 240.0.0.0/4 with the
// broadcast address. Some are used for real networks next to the host
// (carrier-grade NAT and VPN overlays in 100.64.0.0/10, proxies' "fake IP"
// pools in 198.18.0.0/15), so an address there could reach the LAN.
var notGlobal = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// documentation are the ranges reserved for examples (RFC 5737). The fake
// PIA of the tests uses them, so only a test build accepts them; see
// documentationIsPublic.
var documentation = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
}

// IsPublicIPv4 reports whether ip is an IPv4 address on the internet. Only
// such addresses may come from PIA, DoH or the state file: the firewall's
// exceptions outside the tunnel are opened to them.
func IsPublicIPv4(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	for _, p := range notGlobal {
		if p.Contains(ip) {
			return documentationIsPublic && inAny(documentation, ip)
		}
	}
	return true
}

// InTunnel reports whether ip is in PIA's network inside the tunnel, where
// its resolvers are.
func InTunnel(ip netip.Addr) bool { return pia10.Contains(ip) }

func inAny(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckServer returns an error unless s has a public IPv4 address and a name
// that is safe as a TLS server name.
func CheckServer(s Server) error {
	if !IsPublicIPv4(s.IP) {
		return fmt.Errorf("invalid server address %s", s.IP)
	}
	if !cnPattern.MatchString(s.CN) {
		return fmt.Errorf("invalid server name %q", truncate(s.CN))
	}
	return nil
}
