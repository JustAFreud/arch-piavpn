//go:build live

// Live checks against PIA's real infrastructure, without credentials:
// go test -tags live ./internal/pia (or make live). They confirm the pinned
// trust anchors still match what PIA serves.
package pia

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/assets"
)

func TestLiveServerList(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	list, _, err := FetchServerList(ctx, http.DefaultClient, ServerListURL, pinnedKey(t))
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, r := range list.Regions {
		all = append(all, r.ID)
	}
	usable, _ := list.Usable(all, true)
	t.Logf("%d regions, %d usable with port forwarding", len(list.Regions), len(usable))
	if len(usable) < 20 {
		t.Errorf("only %d usable regions; the format may have changed", len(usable))
	}
}

// The WireGuard servers' API (port 1337) must present a certificate from
// PIA's pinned CA, under the server's certificate name.
func TestLivePinnedCA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	list, _, err := FetchServerList(ctx, http.DefaultClient, ServerListURL, pinnedKey(t))
	if err != nil {
		t.Fatal(err)
	}
	usable, _ := list.Usable([]string{"uk", "nl_amsterdam", "de-frankfurt", "ca_toronto"}, true)
	if len(usable) == 0 {
		t.Fatal("no usable test region")
	}
	pool, err := assets.PIACAPool()
	if err != nil {
		t.Fatal(err)
	}
	s := usable[0].Servers.WireGuard[0]
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: &tls.Config{
		RootCAs: pool, ServerName: s.CN, MinVersion: tls.VersionTLS12,
	}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(s.IP.String(), "1337"))
	if err != nil {
		t.Fatalf("TLS to %s (%s) with the pinned CA: %v", s.CN, s.IP, err)
	}
	state := conn.(*tls.Conn).ConnectionState()
	t.Logf("%s: verified, certificate CN %s, TLS %s", s.IP, state.PeerCertificates[0].Subject.CommonName, tls.VersionName(state.Version))
	_ = conn.Close()
}
