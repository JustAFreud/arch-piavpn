package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

// An address is allowed through the firewall before it is dialled, and not
// dialled when that fails; a name is never dialled.
func TestAllowingDial(t *testing.T) {
	var events []string
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		events = append(events, "dial "+addr)
		return nil, errors.New("test dialer")
	}
	allowErr := error(nil)
	allow := func(ip netip.Addr) error {
		events = append(events, "allow "+ip.String())
		return allowErr
	}
	d := allowing(dial, allow)
	_, _ = d(context.Background(), "tcp", "9.9.9.9:443")
	if !slices.Equal(events, []string{"allow 9.9.9.9", "dial 9.9.9.9:443"}) {
		t.Errorf("events %v", events)
	}
	events, allowErr = nil, errors.New("nft failed")
	if _, err := d(context.Background(), "tcp", "9.9.9.9:443"); err == nil || len(events) != 1 {
		t.Errorf("dialled although the firewall refused: %v, %v", events, err)
	}
	if _, err := d(context.Background(), "tcp", "dns.quad9.net:443"); err == nil {
		t.Error("dialled a name")
	}
	events, allowErr = nil, nil
	for _, addr := range []string{"192.168.1.10:443", "10.0.0.1:443", "127.0.0.1:443", "100.64.0.1:443"} {
		if _, err := d(context.Background(), "tcp", addr); err == nil || len(events) != 0 {
			t.Errorf("%s: let through or dialled although it is not an internet address: %v, %v", addr, events, err)
		}
	}
}

func TestReservedPorts(t *testing.T) {
	cfg := &config.Config{Network: config.Network{WebUIPort: 8080, InboundPorts: []uint16{6881, 9000}}}
	if got := reservedPorts(cfg); !slices.Equal(got, []uint16{8080, config.ControlAPIPort, 6881, 9000}) {
		t.Errorf("reserved %v", got)
	}
}
