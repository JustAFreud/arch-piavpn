package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/state"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

// While the tunnel is down, an address is allowed through the firewall
// before it is dialled with the bootstrap mark, and not dialled when that
// fails; while a tunnel is set up, it goes through the tunnel and the
// firewall is not opened. A name, or an address that is not on the
// internet, is never dialled.
func TestPIADial(t *testing.T) {
	var events []string
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		events = append(events, "dial "+addr)
		return nil, errors.New("test dialer")
	}
	tunnel := func(_ context.Context, _, addr string) (net.Conn, error) {
		events = append(events, "tunnel "+addr)
		return nil, errors.New("test dialer")
	}
	allowErr := error(nil)
	allow := func(ip netip.Addr) error {
		events = append(events, "allow "+ip.String())
		return allowErr
	}
	d := piaDial(dial, tunnel, allow)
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
	events, allowErr = nil, fmt.Errorf("wrapped: %w", supervisor.ErrTunnelSet)
	_, _ = d(context.Background(), "tcp", "9.9.9.9:443")
	if !slices.Equal(events, []string{"allow 9.9.9.9", "tunnel 9.9.9.9:443"}) {
		t.Errorf("with a tunnel set up: events %v, want the call through the tunnel only", events)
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
	if got := neverForwarded(cfg); !slices.Equal(got, []uint16{8080, config.ControlAPIPort, 6881, 9000}) {
		t.Errorf("reserved %v", got)
	}
}

// The token stays off the /state volume: one an older version saved there
// is removed at start, the lease beside it is kept, and the token store is
// the file under /run.
func TestOpenStoresKeepsTheTokenOffTheVolume(t *testing.T) {
	dir := t.TempDir()
	statePath, tokenPath := filepath.Join(dir, "state", "state.json"), filepath.Join(dir, "run", "token.json")
	old := &state.Store{Path: statePath}
	lease := state.Lease{Region: "uk", Server: "london401", ServerIP: netip.MustParseAddr("212.102.53.78"), Port: 47047,
		Obtained: time.Now(), Expires: time.Now().Add(time.Hour), Payload: config.NewSecret("payload"), Signature: config.NewSecret("signature")}
	if err := old.Update(func(st *state.State) {
		st.Token = state.Token{Value: config.NewSecret("fake-old-token"), Fetched: time.Now(), Account: "fake-account-hash"}
		st.Lease = lease
	}); err != nil {
		t.Fatal(err)
	}

	stateStore, tokenStore := openStores(slog.New(slog.NewTextHandler(io.Discard, nil)), statePath, tokenPath)
	raw, err := os.ReadFile(statePath) //nolint:gosec // a file in the test's own temporary folder
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"fake-old-token", "fake-account-hash", `"token"`} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the state file still holds %s:\n%s", s, raw)
		}
	}
	if st, err := stateStore.Load(); err != nil || st.Lease.Port != lease.Port {
		t.Errorf("the lease was lost: %+v, %v", st.Lease, err)
	}
	if tokenStore.Path != tokenPath {
		t.Errorf("token store %s, want %s", tokenStore.Path, tokenPath)
	}
}
