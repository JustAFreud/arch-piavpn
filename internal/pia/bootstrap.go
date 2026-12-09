package pia

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/state"
)

// Resolver looks up a name's public IPv4 addresses.
type Resolver interface {
	LookupIPv4(ctx context.Context, name string) ([]netip.Addr, error)
}

// BootstrapHTTP returns the HTTP client piavpn uses for PIA's web API (token,
// server list) while the tunnel is down. Names are resolved with r, and
// allow is called with the addresses before any connection, so the firewall
// can add them to its bootstrap set; nothing is dialled that was not allowed
// first. TLS is verified normally, against the URL's host name, with roots
// (nil means the system's).
//
// Connections are never reused: the firewall resets its bootstrap set for
// every connection attempt, which would silently cut a kept connection, and
// requests sent on it would hang until they time out, attempt after attempt.
// A new connection per request is dialled, and so allowed, afresh. These
// calls are rare (a token a day, a server list every few hours).
func BootstrapHTTP(r Resolver, dial DialFunc, roots *x509.CertPool, allow func([]netip.Addr) error) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := r.LookupIPv4(ctx, host)
				if err != nil {
					return nil, err
				}
				if err := allow(ips); err != nil {
					return nil, fmt.Errorf("allowing %s through the firewall: %w", host, err)
				}
				var errs []error
				for _, ip := range ips {
					conn, err := dial(ctx, network, net.JoinHostPort(ip.String(), port))
					if err == nil {
						return conn, nil
					}
					errs = append(errs, err)
				}
				return nil, errors.Join(errs...)
			},
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true,
			DisableKeepAlives: true, // with HTTP/2 too: one request per connection
		},
	}
}

// ResolvedMaxAge is how long a remembered address is used when DoH fails.
// PIA's API addresses rarely change, and TLS still checks the name, so an
// old address can only fail, never mislead.
const ResolvedMaxAge = 30 * 24 * time.Hour

// CachedResolver remembers what Resolver resolved in the state file, and
// answers from there when Resolver fails (DoH down or blocked), so piavpn
// can still reach PIA after a restart.
type CachedResolver struct {
	Resolver Resolver
	State    *state.Store
	Now      func() time.Time // for tests; nil means time.Now
}

// LookupIPv4 implements Resolver.
func (c *CachedResolver) LookupIPv4(ctx context.Context, name string) ([]netip.Addr, error) {
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	addrs, err := c.Resolver.LookupIPv4(ctx, name)
	if err == nil {
		_ = c.State.Update(func(st *state.State) { st.Resolved[name] = state.Resolved{Addrs: addrs, At: now} })
		return addrs, nil
	}
	st, _ := c.State.Load()
	if r, ok := st.Resolved[name]; ok && len(r.Addrs) > 0 && now.Sub(r.At) < ResolvedMaxAge && !r.At.After(now) {
		return r.Addrs, nil
	}
	return nil, err
}
