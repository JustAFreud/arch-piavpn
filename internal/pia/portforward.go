package pia

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/dns"
)

// pfPort is the port-forwarding API's port on a WireGuard server.
const pfPort = 19999

// Grant is a forwarded port: what getSignature returns, decoded. Payload
// and Signature are sent back on every bindPort; the payload holds the
// token, so both are secrets.
type Grant struct {
	Port      uint16
	Expires   time.Time
	Payload   config.Secret
	Signature config.Secret
}

// BindError is bindPort's refusal, with PIA's message (for example an
// expired or unknown payload).
type BindError struct{ Message string }

func (e *BindError) Error() string { return "PIA refused to bind the port: " + e.Message }

// PortForwardClient asks the server we are connected to for a forwarded
// port, and keeps it bound. The calls go to the server's WireGuard address,
// as in PIA's own scripts; with an unmarked socket that address is routed
// through the tunnel. The certificate is checked as for addKey: PIA's pinned
// CA, under the server's name.
type PortForwardClient struct {
	Dial dns.DialFunc // unmarked, so the calls travel inside the tunnel
	CA   *x509.CertPool
}

// GetSignature asks server s for a forwarded port.
func (c *PortForwardClient) GetSignature(ctx context.Context, s Server, token config.Secret) (*Grant, error) {
	op := fmt.Sprintf("getSignature from %s (%s)", s.CN, s.IP)
	body, err := serverGet(ctx, c.Dial, netip.AddrPortFrom(s.IP, pfPort), s.CN, c.CA, "/getSignature", url.Values{"token": {token.Value()}}, op)
	if err != nil {
		return nil, redact(err, token)
	}
	g, err := parseSignature(body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, redact(err, token))
	}
	return g, nil
}

// BindPort binds (or keeps bound) the grant's port on server s. PIA drops
// a port that is not bound again within about 15 minutes.
func (c *PortForwardClient) BindPort(ctx context.Context, s Server, g *Grant) error {
	op := fmt.Sprintf("bindPort %d on %s (%s)", g.Port, s.CN, s.IP)
	q := url.Values{"payload": {g.Payload.Value()}, "signature": {g.Signature.Value()}}
	secrets := []config.Secret{g.Payload, g.Signature, payloadToken(g.Payload)}
	body, err := serverGet(ctx, c.Dial, netip.AddrPortFrom(s.IP, pfPort), s.CN, c.CA, "/bindPort", q, op)
	if err != nil {
		return redact(err, secrets...)
	}
	if err := parseBind(body); err != nil {
		return fmt.Errorf("%s: %w", op, redact(err, secrets...))
	}
	return nil
}

// payloadToken is the token inside a grant's payload (PIA puts it there),
// only so that BindPort's errors can redact it too; empty if there is none.
func payloadToken(payload config.Secret) config.Secret {
	raw, err := base64.StdEncoding.DecodeString(payload.Value())
	if err != nil {
		return config.Secret{}
	}
	var p struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return config.Secret{}
	}
	return config.NewSecret(p.Token)
}

// base64Chars is what a base64 string is made of; isBase64Text also limits
// the length (Go's regexp caps repeat counts at 1000).
var base64Chars = regexp.MustCompile(`^[A-Za-z0-9+/=_-]+$`)

func isBase64Text(s string) bool { return len(s) <= 4096 && base64Chars.MatchString(s) }

// parseSignature validates getSignature's answer and decodes its payload.
func parseSignature(body []byte) (*Grant, error) {
	var a struct {
		Status    string `json:"status"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, errors.New("the answer is not valid JSON")
	}
	if a.Status != "OK" {
		return nil, fmt.Errorf("PIA answered status %q", truncate(a.Status))
	}
	if !isBase64Text(a.Payload) {
		return nil, errors.New("the payload is not base64")
	}
	if !isBase64Text(a.Signature) {
		return nil, errors.New("the signature is not base64")
	}
	raw, err := base64.StdEncoding.DecodeString(a.Payload)
	if err != nil {
		return nil, errors.New("the payload is not base64")
	}
	var p struct {
		Port      int    `json:"port"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, errors.New("the payload is not valid JSON")
	}
	if p.Port < 1024 || p.Port > 65535 {
		return nil, fmt.Errorf("port %d is outside 1024-65535", p.Port)
	}
	expires, err := time.Parse(time.RFC3339Nano, p.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("expires_at %q is not a time", truncate(p.ExpiresAt))
	}
	return &Grant{Port: uint16(p.Port), Expires: expires.UTC(), Payload: config.NewSecret(a.Payload), Signature: config.NewSecret(a.Signature)}, nil
}

// parseBind reads bindPort's answer: status OK, or a refusal.
func parseBind(body []byte) error {
	var a struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return errors.New("the answer is not valid JSON")
	}
	if a.Status != "OK" {
		msg := a.Message
		if msg == "" {
			msg = "status " + a.Status
		}
		return &BindError{Message: truncate(msg)}
	}
	return nil
}
