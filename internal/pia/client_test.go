package pia

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/test/fakepia"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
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
	now = now.Add(24 * time.Hour) // as long as PIA accepts a token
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
			func(err error) bool { var se *StatusError; return errors.As(err, &se) && se.Status == 429 }, "a StatusError with 429"},
		{"bad request", func(p *fakepia.Server, _ *TokenSource) { p.TokenStatus = http.StatusBadRequest },
			func(err error) bool { var se *StatusError; return errors.As(err, &se) && se.Status == 400 }, "a StatusError with 400"},
		{`token "null"`, func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = `{"token":"null"}` }, isUnusable, "no usable token"},
		{"token too short", func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = `{"token":"abc"}` }, isUnusable, "no usable token"},
		{"token with a newline", func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = `{"token":"abcdefghijklmnop\nX-Evil: 1"}` }, isUnusable, "no usable token"},
		{"token too long", func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = `{"token":"` + strings.Repeat("a", 2000) + `"}` }, isUnusable, "no usable token"},
		{"not JSON", func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = `<html>` },
			func(err error) bool { return strings.Contains(err.Error(), "not valid JSON") }, "a JSON error"},
		{"answer too large", func(p *fakepia.Server, _ *TokenSource) { p.TokenBody = strings.Repeat(" ", maxResponse+1) },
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

// The port forwarder also asks for tokens, and tries again within a minute
// when it gets none. That must not become a refused login each time, for which
// PIA may lock the account.
func TestRefusedLoginsWait(t *testing.T) {
	p := fakepia.New(t)
	now := time.Now()
	store := stateStore(t)
	source := func() *TokenSource {
		ts := tokens(p)
		ts.State, ts.Now = store, func() time.Time { return now }
		return ts
	}
	ts := source()
	right := p.Password
	p.Password = "changed"
	if _, err := ts.Token(context.Background()); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	p.Password = right // so a login would now succeed
	now = now.Add(refusedWait - time.Second)
	if _, err := ts.Token(context.Background()); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("before the wait is over: %v, want ErrBadCredentials without asking PIA", err)
	}
	ts = source() // a restarted core
	if _, err := ts.Token(context.Background()); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("before the wait is over, after a restart: %v, want ErrBadCredentials without asking PIA", err)
	}
	now = now.Add(time.Second)
	if _, err := ts.Token(context.Background()); err != nil {
		t.Errorf("after the wait: %v", err)
	}
}

// An answer without an end must not be read into memory first and then found
// too large.
func TestEndlessAnswersAreCutOff(t *testing.T) {
	endless := io.MultiReader(bytes.NewReader(make([]byte, 10*maxResponse)), iotest.ErrReader(errors.New("still reading")))
	_, err := readLimited(&http.Response{Body: io.NopCloser(endless)}, maxResponse)
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("err = %v, want a size error", err)
	}
}

func isUnusable(err error) bool { return strings.Contains(err.Error(), "no usable token") }

// region returns the fake region, through the same parser as the real list.
func region(t *testing.T, p *fakepia.Server) Region {
	t.Helper()
	list, err := parseSignedServerList(p.ServerList, p.ListKey)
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
	return &AddKeyClient{Dial: p.Dial, CA: p.CA}
}

func TestAddKey(t *testing.T) {
	p := fakepia.New(t)
	tok, err := tokens(p).Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := region(t, p)
	pub := wgtypes.Key{1, 2, 3}
	peer, err := addKeyClient(p).AddKey(context.Background(), r.Servers.WireGuard[0], tok, pub)
	if err != nil {
		t.Fatal(err)
	}
	if peer.Endpoint != netip.MustParseAddrPort(fakepia.ServerIP+":1337") || peer.PeerIP != netip.MustParseAddr("10.13.1.2") ||
		peer.ServerVIP != netip.MustParseAddr("10.13.128.1") || len(peer.DNS) != 1 || peer.DNS[0] != netip.MustParseAddr(fakepia.TunnelResolver) {
		t.Errorf("peer = %+v", peer)
	}
	if len(p.RegisteredKey) != 1 || p.RegisteredKey[0] != pub.String()+" "+tok.Value() {
		t.Errorf("registered %v", p.RegisteredKey)
	}
}

// Certificates: only PIA's pinned CA, under the server's own name. A
// certificate from a public CA is refused whatever name it covers: anyone who
// can get one (a mis-issuing CA, a hijacked pvt.site name) could otherwise
// stand in for the server. Before, a failed pinned check was retried under
// the region's pvt.site name with public CAs (found by the security audit,
// A-003).
func TestAddKeyCertificates(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(*fakepia.PIA)
		client func(*fakepia.Server) *AddKeyClient
		ok     bool
	}{
		{"pinned CA", nil, addKeyClient, true},
		{"unknown CA", func(p *fakepia.PIA) { p.WrongCert = true }, addKeyClient, false},
		{"public CA, as a MITM might present", func(p *fakepia.PIA) { p.PublicCert = true }, addKeyClient, false},
		{"pinned CA missing, as if PIA had moved to another", nil, func(p *fakepia.Server) *AddKeyClient {
			c := addKeyClient(p)
			c.CA = x509.NewCertPool()
			return c
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := fakepia.New(t)
			if tt.setup != nil {
				tt.setup(p.PIA)
			}
			tok, _ := tokens(p).Token(context.Background())
			s := region(t, p).Servers.WireGuard[0]
			_, err := tt.client(p).AddKey(context.Background(), s, tok, wgtypes.Key{})
			switch {
			case tt.ok && err != nil:
				t.Fatal(err)
			case !tt.ok && err == nil:
				t.Fatal("accepted")
			case !tt.ok && strings.Contains(err.Error(), tok.Value()):
				t.Errorf("the error contains the token: %v", err)
			}
		})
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
	p.FailRegions = map[string]bool{fakepia.Region: true}
	tok, _ := tokens(p).Token(context.Background())
	r := region(t, p)
	_, err := addKeyClient(p).AddKey(context.Background(), r.Servers.WireGuard[0], tok, wgtypes.Key{})
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusServiceUnavailable {
		t.Errorf("HTTP 503: err = %v, want a StatusError with 503", err)
	}
	p.FailRegions = nil
	if _, err := addKeyClient(p).AddKey(context.Background(), r.Servers.WireGuard[0], config.NewSecret("unknowntoken1234567"), wgtypes.Key{}); err == nil {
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

// Only PIA refusing the token itself calls for a new one: a new login does not
// help against a server error, and too many logins are refused.
func TestTokenRejected(t *testing.T) {
	for err, want := range map[error]bool{
		&StatusError{Status: http.StatusUnauthorized}:                        true,
		&StatusError{Status: http.StatusForbidden}:                           true,
		fmt.Errorf("addKey: %w", &StatusError{Status: http.StatusForbidden}): true,
		&StatusError{Status: http.StatusConflict}:                            false,
		&StatusError{Status: http.StatusTooManyRequests}:                     false,
		&StatusError{Status: http.StatusServiceUnavailable}:                  false,
		ErrBadCredentials: false,
		nil:               false,
	} {
		if got := TokenRejected(err); got != want {
			t.Errorf("TokenRejected(%v) = %v, want %v", err, got, want)
		}
	}
}
