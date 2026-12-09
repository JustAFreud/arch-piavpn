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
		},
	}
}
