package pia

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/test/fakepia"
)

// doh returns a resolver whose upstreams all lead to the fake PIA's DoH
// endpoint (its test certificate is valid for example.com).
func doh(p *fakepia.Server, upstreams ...string) *DoHResolver {
	roots := x509.NewCertPool()
	roots.AddCert(p.Web.Certificate())
	r := &DoHResolver{Dial: p.Dial, Roots: roots}
	for _, u := range upstreams {
		r.Upstreams = append(r.Upstreams, config.Upstream{Addr: netip.MustParseAddr(u), Path: "/dns-query", TLSName: "example.com"})
	}
	return r
}

func TestDoHLookup(t *testing.T) {
	p := fakepia.New(t)
	p.Records["www.privateinternetaccess.com"] = []string{"104.17.0.1", "192.168.1.1", "104.17.0.2"}
	p.Records["lan.example"] = []string{"10.0.0.1", "127.0.0.1"}

	got, err := doh(p, "9.9.9.9").LookupIPv4(context.Background(), "www.privateinternetaccess.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != netip.MustParseAddr("104.17.0.1") || got[1] != netip.MustParseAddr("104.17.0.2") {
		t.Errorf("got %v, want the two public addresses only", got)
	}
	for name, want := range map[string]string{
		"lan.example":     "no public IPv4 address", // only private answers: nothing to allow
		"missing.example": "NameError",
		"bad name..":      "invalid name",
	} {
		if _, err := doh(p, "9.9.9.9").LookupIPv4(context.Background(), name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", name, err, want)
		}
	}
	if _, err := (&DoHResolver{}).LookupIPv4(context.Background(), "example.com"); err == nil {
		t.Error("no upstreams: no error")
	}
}

func TestDoHFallsBackToTheNextUpstream(t *testing.T) {
	p := fakepia.New(t)
	p.Records["example.org"] = []string{"93.184.216.34"}
	r := doh(p, "9.9.9.9", "149.112.112.112")
	r.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "9.9.9.9:") {
			return nil, errors.New("connection refused")
		}
		return p.Dial(ctx, network, addr)
	}
	if got, err := r.LookupIPv4(context.Background(), "example.org"); err != nil || len(got) != 1 {
		t.Errorf("got %v, %v", got, err)
	}
	r.Upstreams[1].TLSName = "wrong.example" // certificate does not match: refused
	if _, err := r.LookupIPv4(context.Background(), "example.org"); err == nil {
		t.Error("an upstream with the wrong certificate name was used")
	}
}

// Every lookup makes its own connection: the firewall may have closed the
// way to the upstream since the last one, cutting a kept connection.
func TestDoHMakesANewConnectionPerLookup(t *testing.T) {
	p := fakepia.New(t)
	p.Records["example.org"] = []string{"93.184.216.34"}
	r := doh(p, "9.9.9.9")
	dials := 0
	r.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials++
		return p.Dial(ctx, network, addr)
	}
	for i := 0; i < 2; i++ {
		if _, err := r.LookupIPv4(context.Background(), "example.org"); err != nil {
			t.Fatal(err)
		}
	}
	if dials != 2 {
		t.Errorf("%d connections for 2 lookups, want 2", dials)
	}
}

func answer(t testing.TB, h dnsmessage.Header, build func(*dnsmessage.Builder)) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, h)
	_ = b.StartAnswers()
	build(&b)
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestParseAnswer(t *testing.T) {
	name := dnsmessage.MustNewName("api.example.")
	target := dnsmessage.MustNewName("edge.cdn.example.")
	other := dnsmessage.MustNewName("evil.example.")
	rh := func(n dnsmessage.Name) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET}
	}
	resp := dnsmessage.Header{Response: true}

	chain := answer(t, resp, func(b *dnsmessage.Builder) {
		_ = b.CNAMEResource(rh(name), dnsmessage.CNAMEResource{CNAME: target})
		_ = b.AResource(rh(target), dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}})
		_ = b.AResource(rh(other), dnsmessage.AResource{A: [4]byte{6, 6, 6, 6}}) // unrelated: ignored
	})
	got, err := parseAnswer(chain, "api.example")
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("1.2.3.4") {
		t.Errorf("CNAME chain: %v, %v", got, err)
	}

	tests := map[string][]byte{
		"only an unrelated name": answer(t, resp, func(b *dnsmessage.Builder) {
			_ = b.AResource(rh(other), dnsmessage.AResource{A: [4]byte{6, 6, 6, 6}})
		}),
		"not a response": answer(t, dnsmessage.Header{}, func(*dnsmessage.Builder) {}),
		"server failure": answer(t, dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeServerFailure}, func(*dnsmessage.Builder) {}),
		"garbage":        []byte("not dns"),
	}
	for n, msg := range tests {
		if _, err := parseAnswer(msg, "api.example"); err == nil {
			t.Errorf("%s: accepted", n)
		}
	}

	// "\u212a" (the Kelvin sign) lowercases to "k" by Unicode rules, not by
	// DNS's: an answer for it is for another name.
	kelvin := answer(t, resp, func(b *dnsmessage.Builder) {
		_ = b.AResource(rh(dnsmessage.MustNewName("\u212aey.example.")), dnsmessage.AResource{A: [4]byte{6, 6, 6, 6}})
	})
	if got, err := parseAnswer(kelvin, "key.example"); err == nil {
		t.Errorf("a name equal only by Unicode case folding: accepted %v", got)
	}
}

func FuzzParseAnswer(f *testing.F) {
	f.Add(answer(f, dnsmessage.Header{Response: true}, func(b *dnsmessage.Builder) {
		_ = b.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("api.example."), Class: dnsmessage.ClassINET},
			dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}})
	}))
	f.Fuzz(func(t *testing.T, msg []byte) {
		addrs, err := parseAnswer(msg, "api.example")
		if err != nil {
			return
		}
		if len(addrs) == 0 || len(addrs) > 17 {
			t.Fatalf("%d addresses", len(addrs))
		}
		for _, a := range addrs {
			if !IsPublicIPv4(a) {
				t.Fatalf("accepted %s", a)
			}
		}
	})
}

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupIPv4(_ context.Context, name string) ([]netip.Addr, error) {
	if a, ok := f[name]; ok {
		return a, nil
	}
	return nil, errors.New("no such name")
}

// The bootstrap client resolves through the resolver, dials each address
// with the dialler it was given (which allows it through the firewall) until
// one connects, and checks TLS against the name.
func TestBootstrapHTTP(t *testing.T) {
	p := fakepia.New(t)
	res := fakeResolver{"example.com": {netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2")}}
	var dialled []string
	refuse := error(nil)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		if refuse != nil {
			return nil, refuse
		}
		if strings.HasPrefix(addr, "203.0.113.1:") {
			return nil, errors.New("timeout")
		}
		return p.Dial(ctx, network, addr)
	}
	roots := x509.NewCertPool()
	roots.AddCert(p.Web.Certificate())
	hc := BootstrapHTTP(res, dial, roots)

	list, _, err := FetchServerList(context.Background(), hc, "https://example.com/vpninfo/servers/v6", p.ListKey)
	if err != nil {
		t.Fatal(err)
	}
	if list.Regions[0].ID != fakepia.Region || len(dialled) != 2 {
		t.Errorf("dialled %v, want both addresses in turn", dialled)
	}

	// The next request makes a new connection, dialled (and so allowed)
	// again: a kept one may have been cut by the firewall since.
	dialled = nil
	if _, _, err := FetchServerList(context.Background(), hc, "https://example.com/vpninfo/servers/v6", p.ListKey); err != nil {
		t.Fatal(err)
	}
	if len(dialled) != 2 {
		t.Errorf("second request: dialled %v; want a new connection", dialled)
	}

	refuse = errors.New("allowing 203.0.113.1 through the firewall: nft failed")
	if _, _, err := FetchServerList(context.Background(), hc, "https://example.com/vpninfo/servers/v6", p.ListKey); err == nil || !strings.Contains(err.Error(), "nft failed") {
		t.Errorf("the dialler refused: err = %v, want its error", err)
	}
	if _, _, err := FetchServerList(context.Background(), hc, "https://unknown.example/x", p.ListKey); err == nil {
		t.Error("unresolvable name: no error")
	}
}
