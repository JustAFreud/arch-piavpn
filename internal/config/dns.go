package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// DNS modes (DNS_MODE).
const (
	DNSModeDoH   = "doh"   // DNS-over-HTTPS to the provider (default)
	DNSModePlain = "plain" // plain DNS to the provider, through the tunnel
	DNSModePIA   = "pia"   // PIA's own resolver, through the tunnel
)

// Upstream is one DNS server. It is always given by IP address, so reaching
// it never needs a DNS lookup of its own.
type Upstream struct {
	Addr netip.Addr
	// For DoH only: the URL path and the name its TLS certificate is checked against.
	Path    string
	TLSName string
}

// URL returns the DoH endpoint, e.g. https://9.9.9.9/dns-query.
func (u Upstream) URL() string { return "https://" + u.Addr.String() + u.Path }

// builtinProviders are the choices for DNS_PROVIDER, besides "custom".
var builtinProviders = map[string][]Upstream{
	"quad9": {
		{Addr: netip.MustParseAddr("9.9.9.9"), Path: "/dns-query", TLSName: "dns.quad9.net"},
		{Addr: netip.MustParseAddr("149.112.112.112"), Path: "/dns-query", TLSName: "dns.quad9.net"},
	},
	"cloudflare": {
		{Addr: netip.MustParseAddr("1.1.1.1"), Path: "/dns-query", TLSName: "cloudflare-dns.com"},
		{Addr: netip.MustParseAddr("1.0.0.1"), Path: "/dns-query", TLSName: "cloudflare-dns.com"},
	},
	"mullvad": {
		{Addr: netip.MustParseAddr("194.242.2.2"), Path: "/dns-query", TLSName: "dns.mullvad.net"},
	},
}

const maxUpstreams = 4

// BootstrapUpstreams are the DoH servers piavpn uses for its own lookups
// while the tunnel is down. They are the configured ones in doh mode; in the
// other modes, which only work through the tunnel, they are the provider's
// DoH servers, or Quad9's for custom plain upstreams.
func (d DNS) BootstrapUpstreams() []Upstream {
	if d.Mode == DNSModeDoH {
		return d.Upstreams
	}
	if u, ok := builtinProviders[d.Provider]; ok {
		return u
	}
	return builtinProviders["quad9"]
}

// parseUpstreams reads DNS_UPSTREAMS for DNS_PROVIDER=custom. In doh mode each
// entry is https://IP/path#tls-name; in plain mode each entry is an IP.
func parseUpstreams(s, mode string) ([]Upstream, error) {
	items := splitList(s)
	if len(items) == 0 {
		return nil, fmt.Errorf("required when DNS_PROVIDER=custom")
	}
	if len(items) > maxUpstreams {
		return nil, fmt.Errorf("at most %d upstreams are allowed", maxUpstreams)
	}
	var out []Upstream
	for _, item := range items {
		var u Upstream
		var err error
		if mode == DNSModeDoH {
			u, err = parseDoHUpstream(item)
		} else {
			u, err = parsePlainUpstream(item)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

func parseDoHUpstream(item string) (Upstream, error) {
	const want = "expected https://IP/path#tls-name, e.g. https://9.9.9.9/dns-query#dns.quad9.net"
	u, err := url.Parse(item)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Port() != "" {
		return Upstream{}, fmt.Errorf("%q: %s", item, want)
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !addr.Is4() {
		return Upstream{}, fmt.Errorf("%q: the host must be an IPv4 address (no DNS lookup is possible before DNS works); %s", item, want)
	}
	if u.Fragment == "" || !validHostname(u.Fragment) {
		return Upstream{}, fmt.Errorf("%q: add the TLS name after '#'; %s", item, want)
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/dns-query"
	}
	return Upstream{Addr: addr, Path: path, TLSName: strings.ToLower(u.Fragment)}, nil
}

func parsePlainUpstream(item string) (Upstream, error) {
	addr, err := netip.ParseAddr(item)
	if err != nil || !addr.Is4() {
		return Upstream{}, fmt.Errorf("%q is not an IPv4 address", item)
	}
	return Upstream{Addr: addr}, nil
}

// hostname is one or more dot-separated DNS labels: letters, digits and
// inner hyphens, at most 63 characters each.
var hostname = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validHostname(h string) bool { return len(h) <= 253 && hostname.MatchString(h) }
