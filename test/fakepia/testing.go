package fakepia

import (
	"context"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"testing"
)

// Server is a fake PIA running in-process for a test.
type Server struct {
	*PIA
	Web *httptest.Server // token, server list and DoH (httptest's own certificate)
	WG  *httptest.Server // addKey, standing in for port 1337
}

var quiet = log.New(io.Discard, "", 0) // rejected certificates are expected in tests

// New starts a fake PIA for a test; it stops when the test ends.
func New(t testing.TB) *Server {
	t.Helper()
	p, err := Build(Options{Username: "p1234567", Password: "correct horse"})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{PIA: p, Web: httptest.NewUnstartedServer(p.WebHandler()), WG: httptest.NewUnstartedServer(p.WGHandler())}
	s.Web.Config.ErrorLog, s.WG.Config.ErrorLog = quiet, quiet
	s.WG.TLS = p.WGTLS()
	s.Web.StartTLS()
	s.WG.StartTLS()
	t.Cleanup(func() { s.Web.Close(); s.WG.Close() })
	return s
}

// Dial connects any ":1337" address to the fake WireGuard API, and anything
// else to the web server: tests use it in place of the real network.
func (s *Server) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return Dial(s.Web.Listener.Addr().String(), s.WG.Listener.Addr().String())(ctx, network, addr)
}
