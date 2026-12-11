package pia

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/test/fakepia"
)

func tokens(p *fakepia.Server) *TokenSource {
	return &TokenSource{
		HTTP: p.Web.Client(), URL: p.Web.URL + "/api/client/v2/token",
		Username: config.NewSecret(p.Username), Password: config.NewSecret(p.Password),
	}
}

func TestTokenIsCachedAndRenewed(t *testing.T) {
	p := fakepia.New(t)
	now := time.Now()
	ts := tokens(p)
	ts.Now = func() time.Time { return now }

	first, err := ts.Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	again, _ := ts.Token(context.Background())
	if again.Value() != first.Value() || len(p.Tokens) != 1 {
		t.Errorf("a fresh token was not reused (%d requests)", len(p.Tokens))
	}
	now = now.Add(tokenRefreshAfter + time.Minute)
	renewed, _ := ts.Token(context.Background())
	if renewed.Value() == first.Value() {
		t.Error("an old token was not renewed")
	}
	ts.Invalidate()
	if after, _ := ts.Token(context.Background()); after.Value() == renewed.Value() {
		t.Error("an invalidated token was reused")
	}
	if got := len(p.Tokens); got != 3 {
		t.Errorf("%d token requests, want 3", got)
	}
}

func TestTokenErrors(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(*fakepia.Server, *TokenSource)
		check  func(error) bool
		reason string
	}{
		{"wrong password", func(_ *fakepia.Server, ts *TokenSource) { ts.Password = config.NewSecret("wrong") },
			func(err error) bool { return errors.Is(err, ErrBadCredentials) }, "ErrBadCredentials"},
		{"rate limited", func(p *fakepia.Server, _ *TokenSource) { p.TokenStatus = http.StatusTooManyRequests },
			func(err error) bool { var se *StatusError; return errors.As(err, &se) && se.Temporary() }, "a temporary StatusError"},
		{"bad request", func(p *fakepia.Server, _ *TokenSource) { p.TokenStatus = http.StatusBadRequest },
			func(err error) bool { var se *StatusError; return errors.As(err, &se) && !se.Temporary() }, "a permanent StatusError"},
		{`token "null"`, func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = `{"token":"null"}` }, isUnusable, "no usable token"},
		{"token too short", func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = `{"token":"abc"}` }, isUnusable, "no usable token"},
		{"token with a newline", func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = `{"token":"abcdefghijklmnop\nX-Evil: 1"}` }, isUnusable, "no usable token"},
		{"token too long", func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = `{"token":"` + strings.Repeat("a", 2000) + `"}` }, isUnusable, "no usable token"},
		{"not JSON", func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = `<html>` },
			func(err error) bool { return strings.Contains(err.Error(), "not valid JSON") }, "a JSON error"},
		{"endless answer", func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = strings.Repeat(" ", maxResponse+1) },
			func(err error) bool { return strings.Contains(err.Error(), "larger than") }, "a size error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := fakepia.New(t)
			ts := tokens(p)
			tt.setup(p, ts)
			_, err := ts.Token(context.Background())
			if err == nil || !tt.check(err) {
				t.Errorf("err = %v, want %s", err, tt.reason)
			}
			if err != nil && strings.Contains(err.Error(), p.Password) {
				t.Error("the error contains the password")
			}
		})
	}
}

func isUnusable(err error) bool { return strings.Contains(err.Error(), "no usable token") }

// region returns the fake region, through the same parser as the real list.
func region(t *testing.T, p *fakepia.Server) Region {
	t.Helper()
	list, err := ParseSignedServerList(p.ServerList, p.ListKey)
	if err != nil {
		t.Fatal(err)
	}
	usable, _ := list.Usable([]string{fakepia.Region}, true)
	if len(usable) != 1 {
		t.Fatal("fake region not usable")
	}
	return usable[0]
}

func addKeyClient(p *fakepia.Server) *AddKeyClient {
	return &AddKeyClient{Dial: p.Dial, CA: p.CA, PublicRoots: p.PublicCA}
}

func TestAddKey(t *testing.T) {
	p := fakepia.New(t)
	tok, err := tokens(p).Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := region(t, p)
	pub := Key{1, 2, 3}
	peer, err := addKeyClient(p).AddKey(context.Background(), r, r.Servers.WireGuard[0], tok, pub)
	if err != nil {
		t.Fatal(err)
	}
	if peer.Endpoint != netip.MustParseAddrPort(fakepia.ServerIP+":1337") || peer.PeerIP != netip.MustParseAddr("10.13.1.2") ||
		peer.ServerVIP != netip.MustParseAddr("10.13.128.1") || len(peer.DNS) != 1 || peer.DNS[0] != netip.MustParseAddr(fakepia.TunnelResolver) || peer.TLSMode != pinnedCA {
		t.Errorf("peer = %+v", peer)
	}
	if len(p.RegisteredKey) != 1 || p.RegisteredKey[0] != pub.String()+" "+tok.Value() {
		t.Errorf("registered %v", p.RegisteredKey)
	}
}

// Certificates: the pinned CA first, the public pvt.site name only as a
// fallback, and nothing else.
func TestAddKeyCertificates(t *testing.T) {
	tests := []struct {
		name     string
		client   func(*fakepia.Server) *AddKeyClient
		wrong    bool
		wantMode string // empty: must fail
	}{
		{"pinned CA", addKeyClient, false, pinnedCA},
		{"pinned CA fails, public name works", func(p *fakepia.Server) *AddKeyClient {
			c := addKeyClient(p)
			c.CA = x509.NewCertPool() // as if PIA had moved to another CA
			return c
		}, false, publicCA},
		{"unknown CA everywhere", addKeyClient, true, ""},
		{"no public roots either", func(p *fakepia.Server) *AddKeyClient {
			c := addKeyClient(p)
			c.CA, c.PublicRoots = x509.NewCertPool(), x509.NewCertPool()
			return c
		}, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := fakepia.New(t)
			p.WrongCert = tt.wrong
			tok, _ := tokens(p).Token(context.Background())
			r := region(t, p)
			peer, err := tt.client(p).AddKey(context.Background(), r, r.Servers.WireGuard[0], tok, Key{})
			switch {
			case tt.wantMode == "" && err == nil:
				t.Fatalf("accepted (%s)", peer.TLSMode)
			case tt.wantMode == "":
				if strings.Contains(err.Error(), tok.Value()) {
					t.Errorf("the error contains the token: %v", err)
				}
			case err != nil:
				t.Fatal(err)
			case peer.TLSMode != tt.wantMode:
				t.Errorf("mode %q, want %q", peer.TLSMode, tt.wantMode)
			}
		})
	}
}

// Without a region name there is no fallback.
func TestAddKeyNoFallbackWithoutRegionName(t *testing.T) {
	p := fakepia.New(t)
	tok, _ := tokens(p).Token(context.Background())
	r := region(t, p)
	r.DNS = ""
	c := addKeyClient(p)
	c.CA = x509.NewCertPool()
	if _, err := c.AddKey(context.Background(), r, r.Servers.WireGuard[0], tok, Key{}); err == nil {
		t.Error("accepted without the pinned CA and without a region name")
	}
}

func TestAddKeyHostileAnswers(t *testing.T) {
	ok := func(field, value string) string {
		fields := map[string]string{
			"status": `"OK"`, "server_key": `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`, "server_port": `1337`,
			"peer_ip": `"10.13.1.2"`, "server_vip": `"10.13.128.1"`, "dns_servers": `["10.0.0.243"]`,
		}
		fields[field] = value
		var parts []string
		for k, v := range fields {
			parts = append(parts, `"`+k+`":`+v)
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	tests := map[string]string{
		"status ERROR":          ok("status", `"ERROR"`),
		"short server key":      ok("server_key", `"AAAA"`),
		"port 0":                ok("server_port", `0`),
		"port 70000":            ok("server_port", `70000`),
		"peer ip on the LAN":    ok("peer_ip", `"192.168.1.50"`),
		"peer ip public":        ok("peer_ip", `"8.8.8.8"`),
		"server vip public":     ok("server_vip", `"1.1.1.1"`),
		"DNS server on the LAN": ok("dns_servers", `["192.168.1.1"]`),
		"DNS server IPv6":       ok("dns_servers", `["fe80::1"]`),
		"too many DNS servers":  ok("dns_servers", `["10.0.0.1","10.0.0.2","10.0.0.3","10.0.0.4","10.0.0.5"]`),
		"not JSON":              `<html>`,
	}
	for name, body := range tests {
		if _, err := parseAddKey([]byte(body), netip.MustParseAddr(fakepia.ServerIP)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseAddKey([]byte(ok("status", `"OK"`)), netip.MustParseAddr(fakepia.ServerIP)); err != nil {
		t.Errorf("valid answer rejected: %v", err)
	}

	p := fakepia.New(t)
	p.AddKeyStatus = http.StatusServiceUnavailable
	tok, _ := tokens(p).Token(context.Background())
	r := region(t, p)
	_, err := addKeyClient(p).AddKey(context.Background(), r, r.Servers.WireGuard[0], tok, Key{})
	var se *StatusError
	if !errors.As(err, &se) || !se.Temporary() {
		t.Errorf("HTTP 503: err = %v, want a temporary StatusError", err)
	}
	p.AddKeyStatus = 0
	if _, err := addKeyClient(p).AddKey(context.Background(), r, r.Servers.WireGuard[0], config.NewSecret("unknowntoken1234567"), Key{}); err == nil {
		t.Error("an unknown token was accepted")
	}
}

func FuzzParseAddKey(f *testing.F) {
	f.Add([]byte(`{"status":"OK","server_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","server_port":1337,"peer_ip":"10.1.2.3","server_vip":"10.1.0.1","dns_servers":["10.0.0.243"]}`))
	server := netip.MustParseAddr(fakepia.ServerIP)
	f.Fuzz(func(t *testing.T, body []byte) {
		p, err := parseAddKey(body, server)
		if err != nil {
			return
		}
		// Accepted answers can only point inside PIA's network, or at the server we called.
		if p.Endpoint.Addr() != server || !pia10.Contains(p.PeerIP) || !pia10.Contains(p.ServerVIP) {
			t.Fatalf("accepted %+v", p)
		}
		for _, d := range p.DNS {
			if !pia10.Contains(d) {
				t.Fatalf("accepted DNS server %s", d)
			}
		}
	})
}

func TestParseKey(t *testing.T) {
	k := Key{9, 8, 7}
	got, err := ParseKey(k.String())
	if err != nil || got != k {
		t.Errorf("round trip: %v %v", got, err)
	}
	for _, bad := range []string{"", "AAAA", "not base64!", k.String() + "AAAA"} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("ParseKey(%q) accepted", bad)
		}
	}
}
