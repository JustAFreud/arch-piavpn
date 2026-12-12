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
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

// apiPort is the WireGuard servers' HTTPS API.
const apiPort = 1337

// DialFunc opens a TCP connection; piavpn's marks its sockets so the
// firewall lets them out (see firewall.MarkBootstrap).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Peer is what addKey returns: everything needed to configure the tunnel.
type Peer struct {
	Endpoint  netip.AddrPort // the server we registered with, and its WireGuard port
	ServerKey Key
	PeerIP    netip.Addr   // our address inside the tunnel
	ServerVIP netip.Addr   // the server's address inside the tunnel (port forwarding)
	DNS       []netip.Addr // PIA's resolvers, reachable only through the tunnel
	TLSMode   string       // how the server's certificate was verified, for the logs
}

// pinnedCA and publicCA are the two ways a server's API certificate is
// trusted; see AddKey.
const (
	pinnedCA = "pinned PIA CA"
	publicCA = "public CA (region name)"
)

// pia10 is PIA's in-tunnel network. Addresses for inside the tunnel must be
// in it: anything else could steer traffic to the LAN or the internet.
var pia10 = netip.MustParsePrefix("10.0.0.0/8")

// AddKeyClient registers WireGuard keys with PIA's servers.
type AddKeyClient struct {
	Dial DialFunc
	// CA is PIA's own CA (assets.PIACAPool). PublicRoots are used for the
	// fallback; nil means the system's roots.
	CA, PublicRoots *x509.CertPool
}

// AddKey registers our public key with a server of region r. The server's
// certificate is checked as described in serverTLS; the mode used is
// reported in Peer.TLSMode.
func (c *AddKeyClient) AddKey(ctx context.Context, r Region, s Server, token config.Secret, pub Key) (*Peer, error) {
	addr := netip.AddrPortFrom(s.IP, apiPort)
	q := url.Values{"pt": {token.Value()}, "pubkey": {pub.String()}}
	op := fmt.Sprintf("addKey to %s (%s)", s.CN, s.IP)
	body, mode, err := serverTLS(r, s, c.CA, c.PublicRoots, func(name string, roots *x509.CertPool) ([]byte, error) {
		return serverGet(ctx, c.Dial, addr, name, roots, "/addKey", q, op)
	})
	if err != nil {
		return nil, err
	}
	peer, err := parseAddKey(body, s.IP)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	peer.TLSMode = mode
	return peer, nil
}

// serverTLS runs call with the server's certificate checked against PIA's
// pinned CA under the server's name. Only if that fails with a certificate
// error is it tried once more under the region's public pvt.site name with
// public CAs, which PIA's servers also present. It returns which mode
// worked, for the logs.
func serverTLS(r Region, s Server, ca, public *x509.CertPool, call func(name string, roots *x509.CertPool) ([]byte, error)) ([]byte, string, error) {
	body, err := call(s.CN, ca)
	var certErr *tls.CertificateVerificationError
	if err != nil && errors.As(err, &certErr) && r.DNS != "" {
		body, err = call(r.DNS, public)
		return body, publicCA, err
	}
	return body, pinnedCA, err
}

// serverGet makes one GET request to a PIA server's HTTPS API at addr,
// whatever the name says, and verifies its certificate under name. Errors
// never contain the query, which holds the token.
func serverGet(ctx context.Context, dial DialFunc, addr netip.AddrPort, name string, roots *x509.CertPool, path string, q url.Values, op string) ([]byte, error) {
	hc := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dial(ctx, network, addr.String())
			},
			TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
			Proxy:             nil,
		},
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
	key, err := ParseKey(a.ServerKey)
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
