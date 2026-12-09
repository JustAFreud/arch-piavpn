package pia

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/test/fakepia"
)

var fakeGateway = netip.MustParseAddr("10.13.128.1")

// pfSetup returns a fake PIA, a client for it, the region and a token.
func pfSetup(t *testing.T) (*fakepia.Server, *PortForwardClient, Region, config.Secret) {
	t.Helper()
	p := fakepia.New(t)
	tok, err := tokens(p).Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return p, &PortForwardClient{Dial: p.Dial, CA: p.CA, PublicRoots: p.PublicCA}, region(t, p), tok
}

func TestPortForward(t *testing.T) {
	p, c, r, tok := pfSetup(t)
	s := r.Servers.WireGuard[0]
	g, err := c.GetSignature(context.Background(), r, s, fakeGateway, tok)
	if err != nil {
		t.Fatal(err)
	}
	if g.Port != 40001 {
		t.Errorf("port %d, want 40001", g.Port)
	}
	if left := time.Until(g.Expires); left < 59*24*time.Hour || left > 61*24*time.Hour {
		t.Errorf("expires in %s, want about 60 days", left)
	}
	for i := 0; i < 2; i++ {
		if err := c.BindPort(context.Background(), r, s, fakeGateway, g); err != nil {
			t.Fatal(err)
		}
	}
	p.Lock()
	defer p.Unlock()
	if len(p.Binds) != 2 || p.Binds[0] != 40001 {
		t.Errorf("binds %v", p.Binds)
	}
}

// Every failure is an error that names the call, and none contains the
// token, the payload or the signature.
func TestPortForwardErrors(t *testing.T) {
	tests := []struct {
		name  string
		setup func(p *fakepia.PIA)
		// bind: the failure is on bindPort, after a good getSignature; the
		// setup comes after getSignature unless early is set.
		bind, early bool
		check       func(err error) bool
	}{
		{"getSignature 401", func(p *fakepia.PIA) { p.SignatureStatus = http.StatusUnauthorized }, false, true,
			func(err error) bool { var se *StatusError; return errors.As(err, &se) && se.Status == 401 }},
		{"bindPort 409", func(p *fakepia.PIA) { p.BindStatus = http.StatusConflict }, true, false,
			func(err error) bool { var se *StatusError; return errors.As(err, &se) && se.Status == 409 }},
		{"bind refused", func(p *fakepia.PIA) { p.BindRefusal = "port expired" }, true, false,
			func(err error) bool { var be *BindError; return errors.As(err, &be) && be.Message == "port expired" }},
		{"payload expired", func(p *fakepia.PIA) { p.PFLifetime = -time.Hour }, true, true,
			func(err error) bool { var be *BindError; return errors.As(err, &be) && be.Message == "port expired" }},
		{"wrong certificate", func(p *fakepia.PIA) { p.WrongCert = true }, false, true,
			func(err error) bool { return err != nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, c, r, tok := pfSetup(t)
			s := r.Servers.WireGuard[0]
			setup := func() { p.Lock(); tt.setup(p.PIA); p.Unlock() }
			if tt.early {
				setup()
			}
			g, err := c.GetSignature(context.Background(), r, s, fakeGateway, tok)
			if tt.bind {
				if err != nil {
					t.Fatal(err)
				}
				if !tt.early {
					setup()
				}
				err = c.BindPort(context.Background(), r, s, fakeGateway, g)
			}
			if err == nil || !tt.check(err) {
				t.Fatalf("err = %v", err)
			}
			for _, secret := range secretsOf(tok, g) {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error contains a secret: %v", err)
				}
			}
		})
	}
}

func secretsOf(tok config.Secret, g *Grant) []string {
	out := []string{tok.Value()}
	if g != nil {
		out = append(out, g.Payload.Value(), g.Signature.Value())
	}
	return out
}

// A grant never prints its payload or signature.
func TestGrantNeverPrints(t *testing.T) {
	g := Grant{Port: 40001, Payload: config.NewSecret("cGF5bG9hZA=="), Signature: config.NewSecret("c2ln")}
	for _, s := range []string{fmt.Sprint(g), fmt.Sprintf("%+v", g), fmt.Sprintf("%#v", g)} {
		if strings.Contains(s, "cGF5bG9hZA==") || strings.Contains(s, "c2ln") {
			t.Errorf("printed a secret: %s", s)
		}
	}
}

func signatureAnswer(payload string) []byte {
	return fmt.Appendf(nil, `{"status":"OK","payload":%q,"signature":"c2lnbmF0dXJl"}`, base64.StdEncoding.EncodeToString([]byte(payload)))
}

func TestParseSignatureHostile(t *testing.T) {
	good := `{"token":"t","port":47047,"expires_at":"2027-02-07T12:00:00.123456789Z"}`
	if g, err := parseSignature(signatureAnswer(good)); err != nil || g.Port != 47047 || g.Expires.Year() != 2027 {
		t.Fatalf("good answer: %+v, %v", g, err)
	}
	tests := map[string][]byte{
		"not JSON":           []byte("<html>"),
		"status ERROR":       []byte(`{"status":"ERROR","payload":"x","signature":"y"}`),
		"payload not base64": []byte(`{"status":"OK","payload":"not base64!","signature":"c2ln"}`),
		"signature missing":  []byte(`{"status":"OK","payload":"e30="}`),
		"payload not JSON":   signatureAnswer("port=1"),
		"port 0":             signatureAnswer(`{"port":0,"expires_at":"2027-02-07T12:00:00Z"}`),
		"privileged port":    signatureAnswer(`{"port":80,"expires_at":"2027-02-07T12:00:00Z"}`),
		"port too big":       signatureAnswer(`{"port":70000,"expires_at":"2027-02-07T12:00:00Z"}`),
		"no expiry":          signatureAnswer(`{"port":47047}`),
		"bad expiry":         signatureAnswer(`{"port":47047,"expires_at":"soon"}`),
		"huge payload":       fmt.Appendf(nil, `{"status":"OK","payload":%q,"signature":"c2ln"}`, strings.Repeat("A", 5000)),
	}
	for name, body := range tests {
		if g, err := parseSignature(body); err == nil {
			t.Errorf("%s: accepted %+v", name, g)
		}
	}
}

func TestParseBind(t *testing.T) {
	if err := parseBind([]byte(`{"status":"OK","message":"port scheduled for add"}`)); err != nil {
		t.Error(err)
	}
	var be *BindError
	if err := parseBind([]byte(`{"status":"ERROR","message":"` + strings.Repeat("x", 500) + `"}`)); !errors.As(err, &be) || len(be.Message) > 200 {
		t.Errorf("long refusal: %v", err)
	}
	if err := parseBind([]byte(`nope`)); err == nil {
		t.Error("accepted non-JSON")
	}
}

// FuzzParseSignature: whatever PIA sends, an accepted grant has a usable
// port and a payload and signature that are base64 of bounded size.
func FuzzParseSignature(f *testing.F) {
	f.Add(signatureAnswer(`{"token":"t","port":47047,"expires_at":"2027-02-07T12:00:00Z"}`))
	f.Add([]byte(`{"status":"OK","payload":"","signature":""}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		g, err := parseSignature(body)
		if err != nil {
			return
		}
		if g.Port < 1024 {
			t.Errorf("port %d", g.Port)
		}
		if !isBase64Text(g.Payload.Value()) || !isBase64Text(g.Signature.Value()) {
			t.Errorf("payload or signature not bounded base64")
		}
	})
}
