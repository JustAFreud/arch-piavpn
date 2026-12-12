package pia

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/dns"
)

// lookupTimeout bounds one lookup, across all the upstreams.
const lookupTimeout = 10 * time.Second

// DoHResolver looks up names over DNS-over-HTTPS, by the upstreams' fixed
// addresses. piavpn uses it for its own calls to PIA while the tunnel is
// down, when there is no other safe way to resolve names. The queries go
// through the DNS forwarder's DoH client (dns.DoH), with a new connection
// for each: the firewall may close the way to an upstream between lookups.
type DoHResolver struct {
	Upstreams []config.Upstream
	Dial      DialFunc
	Roots     *x509.CertPool // nil means the system's roots
}

// LookupIPv4 returns the public IPv4 addresses of name, moving to the next
// upstream when one fails or is slow. Private, loopback and other special
// addresses are dropped: they are added to the firewall's bootstrap set,
// which must never open a way to the LAN.
func (r *DoHResolver) LookupIPv4(ctx context.Context, name string) ([]netip.Addr, error) {
	q, err := buildQuery(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	upstream := &dns.DoH{Upstreams: r.Upstreams, Dial: dns.DialFunc(r.Dial), Roots: r.Roots, NoKeepAlive: true}
	answer, err := upstream.Exchange(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("resolving %s: %w", name, err)
	}
	return parseAnswer(answer, name)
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
