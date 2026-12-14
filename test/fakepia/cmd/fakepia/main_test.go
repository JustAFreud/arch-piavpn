package main

import (
	"net/netip"
	"testing"
)

func TestNextPeerAddr(t *testing.T) {
	for _, tc := range []struct{ after, want string }{
		{"10.13.1.2", "10.13.1.3"},
		{"10.13.1.255", "10.13.2.0"},   // past the old counter's last address
		{"10.13.128.0", "10.13.128.2"}, // skips the server's address
		{"10.13.255.254", "10.13.0.1"}, // starts again at the bottom
	} {
		if got := nextPeerAddr(netip.MustParseAddr(tc.after)); got.String() != tc.want {
			t.Errorf("after %s: got %s, want %s", tc.after, got, tc.want)
		}
	}
}

// TestNextPeerAddrNeverRunsOut hands out more addresses than the subnet holds:
// each is a usable host address, and none repeats before the subnet is used up.
func TestNextPeerAddrNeverRunsOut(t *testing.T) {
	subnet := netip.MustParsePrefix("10.13.0.0/16")
	const usable = 1<<16 - 3 // minus the subnet's first and last, and the server's
	seen := make(map[netip.Addr]bool, usable)
	ip := netip.MustParseAddr("10.13.1.2")
	for i := range usable + 10 {
		if !subnet.Contains(ip) || ip.String() == tunnelIP ||
			ip == subnet.Addr() || ip.String() == "10.13.255.255" {
			t.Fatalf("key %d gets %s", i+1, ip)
		}
		if i < usable {
			if seen[ip] {
				t.Fatalf("key %d gets %s again before the subnet is used up", i+1, ip)
			}
			seen[ip] = true
		}
		ip = nextPeerAddr(ip)
	}
}
