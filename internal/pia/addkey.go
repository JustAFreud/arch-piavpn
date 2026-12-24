package pia

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/dns"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// apiPort is the WireGuard servers' HTTPS API.
const apiPort = 1337

// Peer is what addKey returns: everything needed to configure the tunnel.
type Peer struct {
	Endpoint  netip.AddrPort // the server we registered with, and its WireGuard port
	ServerKey wgtypes.Key
	PeerIP    netip.Addr   // our address inside the tunnel
	ServerVIP netip.Addr   // the server's address inside the tunnel (only shown in status.json)
	DNS       []netip.Addr // PIA's resolvers, reachable only through the tunnel
}

// pia10 is PIA's in-tunnel network. Addresses for inside the tunnel must be
// in it: anything else could steer traffic to the LAN or the internet.
var pia10 = netip.MustParsePrefix("10.0.0.0/8")

// AddKeyClient registers WireGuard keys with PIA's servers.
type AddKeyClient struct {
	Dial dns.DialFunc
	// CA is PIA's own CA (assets.PIACAPool), the only one trusted for its
	// servers' APIs.
	CA *x509.CertPool
}

// AddKey registers our public key with server s. Its certificate must be
// issued by PIA's pinned CA to the server's own name.
func (c *AddKeyClient) AddKey(ctx context.Context, s Server, token config.Secret, pub wgtypes.Key) (*Peer, error) {
	addr := netip.AddrPortFrom(s.IP, apiPort)
	q := url.Values{"pt": {token.Value()}, "pubkey": {pub.String()}}
	op := fmt.Sprintf("addKey to %s (%s)", s.CN, s.IP)
	body, err := serverGet(ctx, c.Dial, addr, s.CN, c.CA, "/addKey", q, op)
	if err != nil {
		return nil, redact(err, token)
	}
	peer, err := parseAddKey(body, s.IP)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, redact(err, token))
	}
	return peer, nil
}

// serverGet makes one GET request to a PIA server's HTTPS API at addr,
// whatever the name says, and verifies its certificate under name. Errors
// never contain the query, which holds the token, but they may quote an answer
// that is not valid HTTP and echoes it: the caller redacts them.
func serverGet(ctx context.Context, dial dns.DialFunc, addr netip.AddrPort, name string, roots *x509.CertPool, path string, q url.Values, op string) ([]byte, error) {
	hc := &http.Client{
		Timeout: 30 * time.Second,
		Transport: noRedirects{&http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dial(ctx, network, addr.String())
			},
			TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
			Proxy:             nil,
		}},
	}
	u := url.URL{Scheme: "https", Host: net.JoinHostPort(name, strconv.Itoa(int(addr.Port()))), Path: path, RawQuery: q.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		// The error text contains the URL, and so the token: keep only the cause.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, &StatusError{op, resp.StatusCode}
	}
	body, err := readLimited(resp, maxResponse)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	return body, nil
}

// parseAddKey validates addKey's answer. The endpoint is always the server
// we called, never an address from the answer.
func parseAddKey(body []byte, server netip.Addr) (*Peer, error) {
	var a struct {
		Status     string   `json:"status"`
		ServerKey  string   `json:"server_key"`
		ServerPort int      `json:"server_port"`
		PeerIP     string   `json:"peer_ip"`
		ServerVIP  string   `json:"server_vip"`
		DNSServers []string `json:"dns_servers"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, errors.New("the answer is not valid JSON")
	}
	if a.Status != "OK" {
		return nil, fmt.Errorf("PIA answered status %q", truncate(a.Status))
	}
	key, err := wgtypes.ParseKey(a.ServerKey)
	if err != nil {
		return nil, fmt.Errorf("server_key: %w", err)
	}
	if a.ServerPort < 1 || a.ServerPort > 65535 {
		return nil, fmt.Errorf("server_port %d is not a port", a.ServerPort)
	}
	peerIP, err := tunnelAddr("peer_ip", a.PeerIP)
	if err != nil {
		return nil, err
	}
	vip, err := tunnelAddr("server_vip", a.ServerVIP)
	if err != nil {
		return nil, err
	}
	if len(a.DNSServers) > 4 {
		return nil, fmt.Errorf("%d DNS servers, more than the 4 expected", len(a.DNSServers))
	}
	p := &Peer{Endpoint: netip.AddrPortFrom(server, uint16(a.ServerPort)), ServerKey: key, PeerIP: peerIP, ServerVIP: vip}
	for _, d := range a.DNSServers {
		addr, err := tunnelAddr("dns_servers", d)
		if err != nil {
			return nil, err
		}
		p.DNS = append(p.DNS, addr)
	}
	return p, nil
}

func tunnelAddr(field, s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() || !pia10.Contains(a) {
		return netip.Addr{}, fmt.Errorf("%s %q is not an address in PIA's 10.0.0.0/8", field, truncate(s))
	}
	return a, nil
}

// redact returns err with every part of a secret replaced. The errors of
// PIA's answers quote the server's text, which could echo what was sent,
// and errors go to the log.
func redact(err error, secrets ...config.Secret) error {
	var be *BindError
	if errors.As(err, &be) {
		return &BindError{Message: redactText(be.Message, secrets)}
	}
	if text := redactText(err.Error(), secrets); text != err.Error() {
		return errors.New(text)
	}
	return err
}

// spellings returns the ways an error can spell each secret: as it is, as a
// request carries it (URL-encoded), and as Go quotes text.
func spellings(secrets []config.Secret) []string {
	var all []string
	for _, s := range secrets {
		v := s.Value()
		all = append(all, v, url.QueryEscape(v), strings.Trim(strconv.Quote(v), `"`))
	}
	return all
}

// minSecretPart is the shortest stretch of a secret that redactText
// replaces. Shorter ones are too likely to be ordinary text.
const minSecretPart = 8

// redactText replaces every stretch of text, minSecretPart characters or
// longer, that occurs in one of the secrets, however spelled. So the secret is
// gone even if the text quotes it in part: cut short by truncate, or from the
// middle (a payload quoting the token). Error texts are short, so a plain scan
// does.
func redactText(text string, secrets []config.Secret) string {
	hidden := make([]bool, len(text))
	for _, v := range spellings(secrets) {
		if len(v) < minSecretPart {
			continue
		}
		for i := 0; i+minSecretPart <= len(text); i++ {
			n := minSecretPart
			if !strings.Contains(v, text[i:i+n]) {
				continue
			}
			for i+n < len(text) && strings.Contains(v, text[i:i+n+1]) {
				n++
			}
			for j := i; j < i+n; j++ {
				hidden[j] = true
			}
		}
	}
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		switch {
		case !hidden[i]:
			b.WriteByte(text[i])
		case i == 0 || !hidden[i-1]:
			b.WriteString("<redacted>")
		}
	}
	return b.String()
}
