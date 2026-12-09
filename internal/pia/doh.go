package pia

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

// maxDNSMessage is the largest DNS answer accepted (the protocol maximum).
const maxDNSMessage = 65535

// DoHResolver looks up names over DNS-over-HTTPS, by the upstreams' fixed
// addresses. piavpn uses it for its own calls to PIA while the tunnel is
// down, when there is no other safe way to resolve names.
type DoHResolver struct {
	Upstreams []config.Upstream
	Dial      DialFunc
	Roots     *x509.CertPool // nil means the system's roots

	mu      sync.Mutex
	clients map[config.Upstream]*http.Client // one per upstream, for connection reuse
}

// LookupIPv4 returns the public IPv4 addresses of name, trying each
// upstream in turn. Private, loopback and other special addresses are
// dropped: they are added to the firewall's bootstrap set, which must never
// open a way to the LAN.
func (r *DoHResolver) LookupIPv4(ctx context.Context, name string) ([]netip.Addr, error) {
	q, err := buildQuery(name)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, u := range r.Upstreams {
		addrs, err := r.ask(ctx, u, q, name)
		if err == nil {
			return addrs, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", u.Addr, err))
	}
	if len(errs) == 0 {
		return nil, errors.New("no DoH upstreams configured")
	}
	return nil, fmt.Errorf("resolving %s: %w", name, errors.Join(errs...))
}

func (r *DoHResolver) client(u config.Upstream) *http.Client {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.clients == nil {
		r.clients = map[config.Upstream]*http.Client{}
	}
	if c, ok := r.clients[u]; ok {
		return c
	}
	addr := net.JoinHostPort(u.Addr.String(), "443")
	c := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext:       func(ctx context.Context, network, _ string) (net.Conn, error) { return r.Dial(ctx, network, addr) },
			TLSClientConfig:   &tls.Config{RootCAs: r.Roots, ServerName: u.TLSName, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true,
			Proxy:             nil,
		},
	}
	r.clients[u] = c
	return c
}

func (r *DoHResolver) ask(ctx context.Context, u config.Upstream, query []byte, name string) ([]netip.Addr, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.URL(), bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.client(u).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := readLimited(resp, maxDNSMessage)
	if err != nil {
		return nil, err
	}
	return parseAnswer(body, name)
}

// hostnamePattern is a plain DNS host name; piavpn only looks up PIA's own.
var hostnamePattern = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$`)

func buildQuery(name string) ([]byte, error) {
	if len(name) > 253 || !hostnamePattern.MatchString(name) {
		return nil, fmt.Errorf("invalid name %q", truncate(name))
	}
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, fmt.Errorf("invalid name %q", truncate(name))
	}
	// ID 0, as RFC 8484 recommends for caching.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	return b.Finish()
}

// parseAnswer returns the A records for name, following CNAMEs within the
// answer (as resolvers send them). Records for other names are ignored.
func parseAnswer(msg []byte, name string) ([]netip.Addr, error) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return nil, fmt.Errorf("invalid DNS answer: %w", err)
	}
	if !h.Response || h.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DNS answer code %s", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, fmt.Errorf("invalid DNS answer: %w", err)
	}
	wanted := map[string]bool{strings.ToLower(strings.TrimSuffix(name, ".")) + ".": true}
	var addrs []netip.Addr
	for len(addrs) <= 16 { // more than enough; keeps the firewall set small
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err == nil {
			addrs, err = readRecord(&p, rh, wanted, addrs)
		}
		if err != nil {
			return nil, fmt.Errorf("invalid DNS answer: %w", err)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no public IPv4 address for %s", truncate(name))
	}
	return addrs, nil
}

// readRecord reads one answer record: a CNAME from a wanted name adds its
// target to the wanted names, and a public A record of a wanted name is kept.
func readRecord(p *dnsmessage.Parser, rh dnsmessage.ResourceHeader, wanted map[string]bool, addrs []netip.Addr) ([]netip.Addr, error) {
	if !wanted[strings.ToLower(rh.Name.String())] {
		return addrs, p.SkipAnswer()
	}
	switch rh.Type {
	case dnsmessage.TypeCNAME:
		c, err := p.CNAMEResource()
		if err != nil {
			return addrs, err
		}
		wanted[strings.ToLower(c.CNAME.String())] = true
	case dnsmessage.TypeA:
		a, err := p.AResource()
		if err != nil {
			return addrs, err
		}
		if ip := netip.AddrFrom4(a.A); isPublic(ip) {
			addrs = append(addrs, ip)
		}
	default:
		return addrs, p.SkipAnswer()
	}
	return addrs, nil
}

func isPublic(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate()
}
