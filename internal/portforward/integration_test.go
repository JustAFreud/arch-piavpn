package portforward

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/state"
	"github.com/JustAFreud/arch-piavpn/test/fakepia"
)

// The real client against the fake PIA: a restart keeps the port, and a
// port PIA no longer accepts is replaced.
func TestAgainstFakePIA(t *testing.T) {
	p := fakepia.New(t)
	tokens := &pia.TokenSource{
		HTTP: p.Web.Client(), URL: p.Web.URL + "/api/client/v2/token",
		Username: config.NewSecret(p.Username), Password: config.NewSecret(p.Password),
	}
	svc := &pia.Service{Tokens: tokens}
	// The fake's first server. Its documentation address is refused in a
	// server list outside the pia package's tests and the test image.
	r := pia.Region{ID: fakepia.Region, PortForward: true}
	s := pia.Server{CN: "fake-" + fakepia.Region + "-1", IP: netip.MustParseAddr(fakepia.ServerIP)}
	store := &state.Store{Path: filepath.Join(t.TempDir(), "state.json")}
	manager := func() *Manager {
		return &Manager{
			API:    &pia.PortForwardClient{Dial: p.Dial, CA: p.CA},
			Tokens: svc, State: store, Reserved: []uint16{8080, 8000},
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
	}
	binds := func() []uint16 { p.Lock(); defer p.Unlock(); return append([]uint16(nil), p.Binds...) }

	m := manager()
	m.Connected(r, s)
	m.Tick(context.Background())
	if m.Status().Port != 40001 {
		t.Fatalf("status %+v", m.Status())
	}

	restarted := manager()
	restarted.Connected(r, s)
	restarted.Tick(context.Background())
	if restarted.Status().Port != 40001 || len(binds()) != 2 {
		t.Errorf("after a restart: port %d, binds %v", restarted.Status().Port, binds())
	}

	p.Lock()
	p.BindRefusal = "port expired"
	p.Unlock()
	restarted.nextAt = restarted.now()
	restarted.Tick(context.Background()) // refused: the lease is dropped
	p.Lock()
	p.BindRefusal = ""
	p.Unlock()
	restarted.nextAt = restarted.now()
	restarted.Tick(context.Background())
	if restarted.Status().Port != 40002 {
		t.Errorf("after a refusal: port %d, want 40002", restarted.Status().Port)
	}
}
