package fakepia

import (
	"context"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

// Server is a fake PIA running in-process for a test.
type Server struct {
	*PIA
	Web *httptest.Server // token, server list and DoH (httptest's own certificate)
	WG  *httptest.Server // addKey, standing in for port 1337
	PF  *httptest.Server // port forwarding, standing in for port 19999
}

var quiet = log.New(io.Discard, "", 0) // rejected certificates are expected in tests

// New starts a fake PIA for a test; it stops when the test ends.
func New(t testing.TB) *Server {
	t.Helper()
	p, err := Build(Options{Username: "p1234567", Password: "correct horse"})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{PIA: p, Web: httptest.NewUnstartedServer(p.WebHandler()),
		WG: httptest.NewUnstartedServer(p.WGHandler()), PF: httptest.NewUnstartedServer(p.PFHandler())}
	s.Web.Config.ErrorLog, s.WG.Config.ErrorLog, s.PF.Config.ErrorLog = quiet, quiet, quiet
	s.WG.TLS, s.PF.TLS = p.WGTLS(), p.WGTLS()
	s.Web.EnableHTTP2 = true // DoH needs it, as on Quad9
	s.Web.StartTLS()
	s.WG.StartTLS()
	s.PF.StartTLS()
	t.Cleanup(func() { s.Web.Close(); s.WG.Close(); s.PF.Close() })
	return s
}

// Dial connects ":1337" addresses to the fake WireGuard API, ":19999" to
// port forwarding, and anything else to the web server: tests use it in
// place of the real network.
func (s *Server) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	target := s.Web.Listener.Addr().String()
	switch {
	case strings.HasSuffix(addr, ":1337"):
		target = s.WG.Listener.Addr().String()
	case strings.HasSuffix(addr, ":19999"):
		target = s.PF.Listener.Addr().String()
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}
