package dns

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

// dohServer is a DoH server over HTTP/2 that answers like fakeUpstream. It
// counts the connections it accepts.
func dohServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *x509.CertPool, *atomic.Int32) {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	conns := &atomic.Int32{}
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return srv, roots, conns
}

func answering(t *testing.T) http.HandlerFunc {
	u := newUpstream()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Header.Get("Content-Type") != "application/dns-message" || r.Method != http.MethodPost {
			t.Errorf("request %s %s, content type %q", r.Proto, r.Method, r.Header.Get("Content-Type"))
		}
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(u.resolve(q))
	}
}

// dialTo sends every connection to addr, whatever was asked: the upstreams
// are given by public addresses the test cannot listen on.
func dialTo(addr string, dialled *[]string, mu *sync.Mutex) DialFunc {
	return func(ctx context.Context, network, asked string) (net.Conn, error) {
		mu.Lock()
		*dialled = append(*dialled, network+" "+asked)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
}

// upstream is a DoH upstream at addr. httptest's certificate is for
// example.com.
func upstream(addr, tlsName string) config.Upstream {
	return config.Upstream{Addr: netip.MustParseAddr(addr), Path: "/dns-query", TLSName: tlsName}
}

func questionFor(name string) dnsmessage.Question {
	return dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
}

func TestDoH(t *testing.T) {
	srv, roots, conns := dohServer(t, answering(t))
	var dialled []string
	var mu sync.Mutex
	d := &DoH{
		Upstreams: []config.Upstream{upstream("9.9.9.9", "example.com")},
		Dial:      dialTo(srv.Listener.Addr().String(), &dialled, &mu),
		Roots:     roots,
	}
	q := query{id: 1, question: questionFor("example.com.")}
	for range 3 {
		msg, _ := q.upstreamQuery(77)
		raw, err := d.Exchange(context.Background(), msg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := checkAnswer(raw, 77, q.question); err != nil {
			t.Fatal(err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("%d connections for 3 queries, want 1 (kept and reused)", n)
	}
	if dialled[0] != "tcp 9.9.9.9:443" {
		t.Errorf("dialled %q, want the upstream's fixed address", dialled[0])
	}
	d.Reset()
	msg, _ := q.upstreamQuery(78)
	if _, err := d.Exchange(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	if n := conns.Load(); n != 2 {
		t.Errorf("%d connections after Reset, want a new one", n)
	}
}

func TestDoHTriesTheNextUpstream(t *testing.T) {
	// httptest's servers share one certificate, so one pool trusts both.
	failing, roots, _ := dohServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	working, _, _ := dohServer(t, answering(t))
	addrs := map[string]string{"192.0.2.1:443": failing.Listener.Addr().String(), "192.0.2.2:443": working.Listener.Addr().String()}
	d := &DoH{
		Upstreams: []config.Upstream{upstream("192.0.2.1", "example.com"), upstream("192.0.2.2", "example.com")},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addrs[addr])
		},
		Roots: roots,
	}
	q := query{question: questionFor("example.com.")}
	msg, _ := q.upstreamQuery(5)
	if _, err := d.Exchange(context.Background(), msg); err != nil {
		t.Errorf("Exchange = %v, want the second upstream's answer", err)
	}

	d2 := &DoH{Upstreams: d.Upstreams[:1], Dial: d.Dial, Roots: roots}
	if _, err := d2.Exchange(context.Background(), msg); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Errorf("Exchange with only a failing upstream = %v, want HTTP 502", err)
	}
}

func TestDoHRefusesOversizedAnswers(t *testing.T) {
	srv, roots, _ := dohServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, maxMessage+1))
	})
	var dialled []string
	var mu sync.Mutex
	d := &DoH{Upstreams: []config.Upstream{upstream("9.9.9.9", "example.com")}, Dial: dialTo(srv.Listener.Addr().String(), &dialled, &mu), Roots: roots}
	if _, err := d.Exchange(context.Background(), []byte{0}); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("Exchange = %v, want a size error", err)
	}
}

// Go's HTTP client quotes an answer that is not valid HTTP. Upstream errors
// are logged, so one that echoes the query must not bring its name along.
func TestDoHErrorsNeverQuoteTheAnswer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = conn.Write(append(query, "\r\n\r\n"...))
		_ = conn.Close()
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	var dialled []string
	var mu sync.Mutex
	d := &DoH{Upstreams: []config.Upstream{upstream("9.9.9.9", "example.com")}, Dial: dialTo(srv.Listener.Addr().String(), &dialled, &mu), Roots: roots}
	_, err := d.Exchange(context.Background(), buildQuery(t, queryOptions{name: "secret-name.example."}))
	if err == nil || !strings.Contains(err.Error(), "not valid HTTP") || strings.Contains(err.Error(), "secret-name") {
		t.Errorf("Exchange = %v, want an error without the answer's text", err)
	}
}

func TestDoHChecksTheServerName(t *testing.T) {
	srv, roots, _ := dohServer(t, answering(t))
	var dialled []string
	var mu sync.Mutex
	// httptest's certificate is for example.com: another name must fail.
	d := &DoH{Upstreams: []config.Upstream{upstream("9.9.9.9", "dns.quad9.net")}, Dial: dialTo(srv.Listener.Addr().String(), &dialled, &mu), Roots: roots}
	if _, err := d.Exchange(context.Background(), []byte{0}); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("Exchange = %v, want a certificate error", err)
	}
}

// udpAndTCP listens on UDP and TCP on the same free port of 127.0.0.1. The
// port is free for UDP; another test may hold it for TCP, so it tries again.
func udpAndTCP(ctx context.Context, t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	for range 20 {
		pc, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", pc.LocalAddr().String())
		if err == nil {
			return pc, l
		}
		_ = pc.Close()
	}
	t.Fatal("no port free for both UDP and TCP")
	return nil, nil
}

// plainServer answers like fakeUpstream over UDP and TCP on one loopback
// port. With truncateUDP, its UDP answers only say "truncated".
func plainServer(t *testing.T, truncateUDP bool) (string, *atomic.Int32) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	pc, l := udpAndTCP(ctx, t)
	addr := pc.LocalAddr().String()
	u := newUpstream()
	tcpQueries := &atomic.Int32{}
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			answer := u.resolve(buf[:n])
			if truncateUDP {
				answer[2] |= 0x02
			}
			_, _ = pc.WriteTo(answer, from)
		}
	})
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			q, err := readFramed(c)
			if err == nil {
				tcpQueries.Add(1)
				_ = writeFramed(c, u.resolve(q))
			}
			_ = c.Close()
		}
	})
	t.Cleanup(func() { cancel(); _ = pc.Close(); _ = l.Close(); wg.Wait() })
	return addr, tcpQueries
}

func TestPlain(t *testing.T) {
	for _, truncate := range []bool{false, true} {
		addr, tcpQueries := plainServer(t, truncate)
		var dialled []string
		var mu sync.Mutex
		p := &Plain{
			Servers: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("10.0.0.243")} },
			Dial:    dialTo(addr, &dialled, &mu),
		}
		q := query{question: questionFor("example.com.")}
		msg, _ := q.upstreamQuery(9)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		raw, err := p.Exchange(ctx, msg)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		m, err := checkAnswer(raw, 9, q.question)
		if err != nil || len(m.Answers) != 1 {
			t.Fatalf("truncate=%v: answer %+v, %v", truncate, m.Header, err)
		}
		if dialled[0] != "udp 10.0.0.243:53" {
			t.Errorf("dialled %q, want the resolver on port 53", dialled[0])
		}
		if want := map[bool]int32{false: 0, true: 1}[truncate]; tcpQueries.Load() != want {
			t.Errorf("truncate=%v: %d TCP queries, want %d", truncate, tcpQueries.Load(), want)
		}
	}
}

func TestPlainWithoutServers(t *testing.T) {
	p := &Plain{Servers: func() []netip.Addr { return nil }}
	if _, err := p.Exchange(context.Background(), []byte{0}); err == nil {
		t.Error("Exchange without servers succeeded")
	}
}

// A redirect is never followed, to http:// above all, which would send the
// query in clear text: it counts as a failed upstream (found by the
// security validation, V-02).
func TestDoHNeverFollowsRedirects(t *testing.T) {
	var followed atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	t.Cleanup(plain.Close)
	for _, to := range []string{plain.URL + "/dns-query", "https://example.com/elsewhere"} {
		srv, roots, _ := dohServer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, to, http.StatusTemporaryRedirect) // 307 keeps the method and body
		})
		var dialled []string
		var mu sync.Mutex
		d := &DoH{
			Upstreams: []config.Upstream{upstream("9.9.9.9", "example.com")},
			Dial:      dialTo(srv.Listener.Addr().String(), &dialled, &mu),
			Roots:     roots,
		}
		msg, _ := query{id: 1, question: questionFor("example.com.")}.upstreamQuery(77)
		if _, err := d.Exchange(context.Background(), msg); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
			t.Errorf("redirect to %s: err = %v, want a failed upstream (HTTP 307)", to, err)
		}
		mu.Lock()
		n := len(dialled)
		mu.Unlock()
		if n != 1 {
			t.Errorf("redirect to %s: %d connections, want only the upstream's: %v", to, n, dialled)
		}
	}
	if n := followed.Load(); n != 0 {
		t.Errorf("the clear-text server got %d requests", n)
	}
}
