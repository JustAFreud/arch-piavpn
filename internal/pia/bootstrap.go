package pia

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/dns"
	"github.com/JustAFreud/arch-piavpn/internal/state"
)

// Resolver looks up a name's public IPv4 addresses.
type Resolver interface {
	LookupIPv4(ctx context.Context, name string) ([]netip.Addr, error)
}

// BootstrapHTTP returns the HTTP client piavpn uses for PIA's web API (token,
// server list). Names are resolved with r, and each address is dialled with
// dial, which picks the way out: outside the tunnel through the firewall's
// bootstrap exception while the tunnel is down, through the tunnel while one
// is set up (piavpn's dialler, in cmd/piavpn). TLS is verified normally,
// against the URL's host name, with roots (nil means the system's).
//
// Connections are never reused. The firewall empties its bootstrap set for
// every connection attempt, which would silently cut a kept connection, and
// requests sent on it would hang until they time out, attempt after attempt.
// A new connection per request is dialled, and its way out chosen, afresh.
// These calls are rare (a token a day, a server list every few hours).
func BootstrapHTTP(r Resolver, dial dns.DialFunc, roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: noRedirects{&http.Transport{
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
		}},
	}
}

// noRedirects removes the Location header from every answer, so http.Client
// returns a redirect as it is and the caller reports its status as an error.
// PIA's APIs do not redirect. Following one would send the request, with the
// login or the token, somewhere else; and the header's text, which the
// server chooses, would end up in the error and the log. (CheckRedirect
// cannot do this: the client parses the header before it asks.)
type noRedirects struct{ http.RoundTripper }

func (t noRedirects) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(req)
	if resp != nil {
		resp.Header.Del("Location")
	}
	return resp, err
}

// resolvedMaxAge is how long a remembered address is used when DoH fails.
// PIA's API addresses rarely change, and TLS still checks the name, so an
// old address can only fail, never mislead.
const resolvedMaxAge = 30 * 24 * time.Hour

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
	if r, ok := st.Resolved[name]; ok && now.Sub(r.At) < resolvedMaxAge && !r.At.After(now) {
		// The state file is not trusted more than a DoH answer.
		if saved := slices.DeleteFunc(slices.Clone(r.Addrs), func(ip netip.Addr) bool { return !IsPublicIPv4(ip) }); len(saved) > 0 {
			return saved, nil
		}
	}
	return nil, err
}
