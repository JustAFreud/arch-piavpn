package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeUpstream answers queries like a resolver: from records, NXDOMAIN with
// an SOA otherwise. answer, when set, replaces that.
type fakeUpstream struct {
	mu      sync.Mutex
	records map[string][]netip.Addr // lower-case name with the dot -> A records
	ttl     uint32
	answer  func(query []byte) ([]byte, error)
	queries [][]byte
	resets  int
}

func (u *fakeUpstream) Exchange(_ context.Context, query []byte) ([]byte, error) {
	u.mu.Lock()
	u.queries = append(u.queries, query)
	answer := u.answer
	u.mu.Unlock()
	if answer != nil {
		return answer(query)
	}
	return u.resolve(query), nil
}

func (u *fakeUpstream) Reset() { u.mu.Lock(); u.resets++; u.mu.Unlock() }

func (u *fakeUpstream) calls() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.queries) }

func (u *fakeUpstream) resolve(query []byte) []byte {
	var p dnsmessage.Parser
	h, _ := p.Start(query)
	q, _ := p.Question()
	u.mu.Lock()
	addrs, ok := u.records[strings.ToLower(q.Name.String())]
	ttl := u.ttl
	u.mu.Unlock()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true}, Questions: []dnsmessage.Question{q}}
	if !ok {
		m.RCode = dnsmessage.RCodeNameError
		m.Authorities = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 3600},
			Body:   &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example."), MBox: dnsmessage.MustNewName("admin.example."), MinTTL: 120},
		}}
	}
	for _, a := range addrs {
		m.Answers = append(m.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
			Body:   &dnsmessage.AResource{A: a.As4()},
		})
	}
	// The upstream's own OPT record, which must not reach the client.
	var opt dnsmessage.ResourceHeader
	_ = opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, false)
	m.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	msg, _ := m.Pack()
	return msg
}

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}
func (l *logBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.buf.String() }

// clock is a settable time.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }
func newClock() *clock                   { return &clock{t: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)} }
func upTunnel(id string) func() Tunnel   { return func() Tunnel { return Tunnel{Up: true, ID: id} } }
func newUpstream() *fakeUpstream {
	return &fakeUpstream{records: map[string][]netip.Addr{"example.com.": {netip.MustParseAddr("192.0.2.1")}}, ttl: 300}
}
func newForwarder(u Upstream, c *clock) (*Forwarder, *logBuffer) {
	logs := &logBuffer{}
	return &Forwarder{Upstream: u, Tunnel: upTunnel("10.13.1.2"), Log: slog.New(slog.NewTextHandler(logs, nil)), Now: c.now}, logs
}

// queryOptions shape a test query.
type queryOptions struct {
	id      uint16
	name    string
	qtype   dnsmessage.Type
	class   dnsmessage.Class
	edns    int  // the client's UDP size; 0 means no OPT record
	do      bool // DNSSEC OK
	cd      bool // checking disabled
	options []dnsmessage.Option
}

func buildQuery(t testing.TB, o queryOptions) []byte {
	t.Helper()
	if o.qtype == 0 {
		o.qtype = dnsmessage.TypeA
	}
	if o.class == 0 {
		o.class = dnsmessage.ClassINET
	}
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: o.id, RecursionDesired: true, CheckingDisabled: o.cd},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(o.name), Type: o.qtype, Class: o.class}},
	}
	if o.edns > 0 {
		var h dnsmessage.ResourceHeader
		if err := h.SetEDNS0(o.edns, dnsmessage.RCodeSuccess, o.do); err != nil {
			t.Fatal(err)
		}
		m.Additionals = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{Options: o.options}}}
	}
	msg, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func unpack(t *testing.T, msg []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(msg); err != nil {
		t.Fatalf("unreadable reply: %v", err)
	}
	return m
}

func TestAnswersThroughTheUpstream(t *testing.T) {
	u := newUpstream()
	f, _ := newForwarder(u, newClock())
	// The client's EDNS options (here a client subnet) must not go upstream.
	subnet := dnsmessage.Option{Code: 8, Data: []byte{0, 1, 24, 0, 203, 0, 113}}
	reply := unpack(t, f.answer(context.Background(), buildQuery(t, queryOptions{id: 4242, name: "Example.COM.", edns: 4096, cd: true, options: []dnsmessage.Option{subnet}}), false))
	if reply.ID != 4242 || !reply.Response || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 1 {
		t.Fatalf("reply = %+v", reply.Header)
	}
	if a := reply.Answers[0].Body.(*dnsmessage.AResource).A; netip.AddrFrom4(a) != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("answer %v", a)
	}
	if got := reply.Questions[0].Name.String(); got != "Example.COM." {
		t.Errorf("the reply's question is %q, not the client's spelling", got)
	}
	// One OPT record: piavpn's, not the upstream's 4096.
	if len(reply.Additionals) != 1 || reply.Additionals[0].Header.Class != ednsSize {
		t.Errorf("additionals = %+v, want piavpn's OPT record only", reply.Additionals)
	}

	if u.calls() != 1 {
		t.Fatalf("%d upstream queries, want 1", u.calls())
	}
	sent := unpack(t, u.queries[0])
	if sent.ID == 4242 {
		t.Error("the upstream query reused the client's ID")
	}
	if !sent.RecursionDesired || !sent.CheckingDisabled || len(sent.Additionals) != 1 {
		t.Errorf("upstream query = %+v, additionals %d", sent.Header, len(sent.Additionals))
	}
	if opt := sent.Additionals[0].Body.(*dnsmessage.OPTResource); len(opt.Options) != 0 {
		t.Errorf("the client's EDNS options went upstream: %+v", opt.Options)
	}
}

func TestServfailWhileTheTunnelIsDown(t *testing.T) {
	u := newUpstream()
	f, _ := newForwarder(u, newClock())
	f.Tunnel = func() Tunnel { return Tunnel{} }
	reply := unpack(t, f.answer(context.Background(), buildQuery(t, queryOptions{id: 7, name: "example.com."}), false))
	if reply.RCode != dnsmessage.RCodeServerFailure || reply.ID != 7 {
		t.Errorf("reply = %+v, want SERVFAIL", reply.Header)
	}
	if u.calls() != 0 {
		t.Errorf("%d upstream queries while the tunnel is down", u.calls())
	}
}

func TestRefusals(t *testing.T) {
	answer, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 1, Response: true}}).Pack()
	notify, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 2, OpCode: 4},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET}}}).Pack()
	two, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 3}, Questions: []dnsmessage.Question{
		{Name: dnsmessage.MustNewName("a.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		{Name: dnsmessage.MustNewName("b.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
	}}).Pack()
	none, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 4}}).Pack()
	for _, c := range []struct {
		name  string
		msg   []byte
		drop  bool
		rcode dnsmessage.RCode
	}{
		{"too short for a header", []byte{1, 2, 3}, true, 0},
		{"an answer, not a query", answer, true, 0},
		{"an opcode other than QUERY", notify, false, dnsmessage.RCodeNotImplemented},
		{"two questions", two, false, dnsmessage.RCodeFormatError},
		{"no question", none, false, dnsmessage.RCodeFormatError},
		{"class CHAOS", buildQuery(t, queryOptions{id: 5, name: "version.bind.", qtype: dnsmessage.TypeTXT, class: dnsmessage.ClassCHAOS}), false, dnsmessage.RCodeNotImplemented},
		{"a zone transfer", buildQuery(t, queryOptions{id: 6, name: "example.com.", qtype: typeAXFR}), false, dnsmessage.RCodeRefused},
		{"a cut-off question", buildQuery(t, queryOptions{id: 8, name: "example.com."})[:16], false, dnsmessage.RCodeFormatError},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newUpstream()
			f, _ := newForwarder(u, newClock())
			reply := f.answer(context.Background(), c.msg, false)
			if u.calls() != 0 {
				t.Errorf("went upstream")
			}
			if c.drop {
				if reply != nil {
					t.Errorf("answered %x, want no answer", reply)
				}
				return
			}
			m := unpack(t, reply)
			if m.RCode != c.rcode || !m.Response || m.ID != binaryID(c.msg) {
				t.Errorf("reply = %+v, want %v with the query's ID", m.Header, c.rcode)
			}
		})
	}
}

func binaryID(msg []byte) uint16 { return uint16(msg[0])<<8 | uint16(msg[1]) }

func TestCache(t *testing.T) {
	u := newUpstream()
	c := newClock()
	f, _ := newForwarder(u, c)
	ask := func(o queryOptions) dnsmessage.Message {
		t.Helper()
		return unpack(t, f.answer(context.Background(), buildQuery(t, o), false))
	}

	ask(queryOptions{id: 1, name: "example.com."})
	c.advance(100 * time.Second)
	m := ask(queryOptions{id: 2, name: "EXAMPLE.com."}) // names are case-insensitive
	if u.calls() != 1 {
		t.Fatalf("%d upstream queries, want 1: the second comes from the cache", u.calls())
	}
	if m.ID != 2 || m.Answers[0].Header.TTL != 200 {
		t.Errorf("cached reply ID %d, TTL %d; want 2 and 300-100", m.ID, m.Answers[0].Header.TTL)
	}
	if m.Questions[0].Name.String() != "EXAMPLE.com." {
		t.Errorf("cached reply's question %q, want the client's spelling", m.Questions[0].Name)
	}
	ask(queryOptions{id: 3, name: "example.com.", edns: 1232, do: true})
	if u.calls() != 2 {
		t.Errorf("a DNSSEC query was answered from a non-DNSSEC answer")
	}
	c.advance(200 * time.Second)
	ask(queryOptions{id: 4, name: "example.com."})
	if u.calls() != 3 {
		t.Errorf("an expired answer was served from the cache")
	}

	// No such name: kept for the SOA's negative TTL (120 s here).
	ask(queryOptions{id: 5, name: "nothing.example."})
	c.advance(119 * time.Second)
	if m := ask(queryOptions{id: 6, name: "nothing.example."}); m.RCode != dnsmessage.RCodeNameError || u.calls() != 4 {
		t.Errorf("NXDOMAIN not cached (rcode %v, %d calls)", m.RCode, u.calls())
	}
	c.advance(2 * time.Second)
	ask(queryOptions{id: 7, name: "nothing.example."})
	if u.calls() != 5 {
		t.Errorf("NXDOMAIN kept past its negative TTL")
	}

	// Failures are not kept.
	u.answer = func([]byte) ([]byte, error) { return nil, errors.New("down") }
	ask(queryOptions{id: 8, name: "fails.example."})
	u.answer = nil
	if m := ask(queryOptions{id: 9, name: "fails.example."}); m.RCode != dnsmessage.RCodeNameError {
		t.Errorf("a SERVFAIL was cached")
	}
}

func TestCacheTTL(t *testing.T) {
	a := func(ttl uint32) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{TTL: ttl}, Body: &dnsmessage.AResource{}}
	}
	soa := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{TTL: 86400}, Body: &dnsmessage.SOAResource{MinTTL: 86400}}
	for _, c := range []struct {
		name string
		m    dnsmessage.Message
		want time.Duration
	}{
		{"lowest answer TTL", dnsmessage.Message{Answers: []dnsmessage.Resource{a(300), a(60), a(900)}}, time.Minute},
		{"capped at an hour", dnsmessage.Message{Answers: []dnsmessage.Resource{a(604800)}}, time.Hour},
		{"TTL 0 is not kept", dnsmessage.Message{Answers: []dnsmessage.Resource{a(0)}}, 0},
		{"no data, capped negative TTL", dnsmessage.Message{Authorities: []dnsmessage.Resource{soa}}, 5 * time.Minute},
		{"no data without an SOA", dnsmessage.Message{}, 0},
		{"truncated", dnsmessage.Message{Header: dnsmessage.Header{Truncated: true}, Answers: []dnsmessage.Resource{a(300)}}, 0},
		{"SERVFAIL", dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}, Answers: []dnsmessage.Resource{a(300)}}, 0},
	} {
		if got := cacheTTL(c.m); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCacheIsBounded(t *testing.T) {
	var c cache
	now := time.Now()
	m := dnsmessage.Message{Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{TTL: 300}, Body: &dnsmessage.AResource{}}}}
	for i := range cacheEntries + 100 {
		c.put(strings.Repeat("x", i%7)+string(rune('a'+i%26))+time.Duration(i).String(), m, now)
	}
	if len(c.entries) != cacheEntries {
		t.Errorf("%d entries, want at most %d", len(c.entries), cacheEntries)
	}
}

func TestBadUpstreamAnswersGetServfail(t *testing.T) {
	good := func(query []byte) dnsmessage.Message { return unpack(t, newUpstream().resolve(query)) }
	for _, c := range []struct {
		name   string
		answer func(query []byte) []byte
	}{
		{"garbage", func([]byte) []byte { return []byte("not dns") }},
		{"empty", func([]byte) []byte { return nil }},
		{"another ID", func(q []byte) []byte { m := good(q); m.ID++; b, _ := m.Pack(); return b }},
		{"a query, not an answer", func(q []byte) []byte { m := good(q); m.Response = false; b, _ := m.Pack(); return b }},
		{"another question", func(q []byte) []byte {
			m := good(q)
			m.Questions[0].Name = dnsmessage.MustNewName("evil.example.")
			b, _ := m.Pack()
			return b
		}},
		{"no question", func(q []byte) []byte { m := good(q); m.Questions = nil; b, _ := m.Pack(); return b }},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newUpstream()
			u.answer = func(q []byte) ([]byte, error) { return c.answer(q), nil }
			f, _ := newForwarder(u, newClock())
			m := unpack(t, f.answer(context.Background(), buildQuery(t, queryOptions{id: 99, name: "example.com."}), false))
			if m.RCode != dnsmessage.RCodeServerFailure || m.ID != 99 || len(m.Answers) != 0 {
				t.Errorf("reply = %+v with %d answers, want SERVFAIL", m.Header, len(m.Answers))
			}
		})
	}
}

func TestUpstreamFailuresAreLoggedOnceAMinute(t *testing.T) {
	u := newUpstream()
	u.answer = func([]byte) ([]byte, error) { return nil, errors.New("connection refused") }
	c := newClock()
	f, logs := newForwarder(u, c)
	for i := range 5 {
		f.answer(context.Background(), buildQuery(t, queryOptions{id: uint16(i), name: "secret-name.example."}), false)
	}
	if n := strings.Count(logs.String(), "did not answer"); n != 1 {
		t.Errorf("%d log lines for 5 failures within a minute, want 1:\n%s", n, logs)
	}
	c.advance(time.Minute)
	f.answer(context.Background(), buildQuery(t, queryOptions{id: 9, name: "secret-name.example."}), false)
	if n := strings.Count(logs.String(), "did not answer"); n != 2 || !strings.Contains(logs.String(), "failures=5") {
		t.Errorf("after a minute: %d lines, want 2 with the count of failures since:\n%s", n, logs)
	}
	if strings.Contains(logs.String(), "secret-name") {
		t.Error("a query name was logged")
	}
}

func TestFailingFor(t *testing.T) {
	u := newUpstream()
	broken := true
	u.answer = func(q []byte) ([]byte, error) {
		if broken {
			return nil, errors.New("timeout")
		}
		return u.resolve(q), nil
	}
	c := newClock()
	f, _ := newForwarder(u, c)
	id := uint16(0)
	ask := func(advance time.Duration) {
		c.advance(advance)
		id++ // a new name each time: no cached answer
		f.answer(context.Background(), buildQuery(t, queryOptions{id: id, name: fmt.Sprintf("n%d.example.com.", id)}), false)
	}
	if d := f.FailingFor(); d != 0 {
		t.Errorf("before any query: %v", d)
	}
	ask(0)
	ask(2 * time.Minute)
	if d := f.FailingFor(); d != 2*time.Minute {
		t.Errorf("failing for %v, want 2m", d)
	}
	c.advance(time.Hour) // nobody asks: no new evidence
	if d := f.FailingFor(); d != 2*time.Minute {
		t.Errorf("without queries: %v, want still 2m", d)
	}
	broken = false
	ask(0)
	if d := f.FailingFor(); d != 0 {
		t.Errorf("after an answer: %v", d)
	}
	broken = true
	ask(0)
	ask(time.Minute)
	f.Tunnel = upTunnel("10.13.1.3")
	if d := f.FailingFor(); d != 0 {
		t.Errorf("a new tunnel before any query: %v, want 0 (the old tunnel's record)", d)
	}
	ask(0)
	if d := f.FailingFor(); d != 0 {
		t.Errorf("a new tunnel's first failure: %v, want 0", d)
	}
	f.Tunnel = func() Tunnel { return Tunnel{} }
	if d := f.FailingFor(); d != 0 {
		t.Errorf("tunnel down: %v, want 0", d)
	}
}

func TestLargeAnswersAreTruncatedOverUDP(t *testing.T) {
	u := newUpstream()
	var many []netip.Addr
	for i := range 100 { // ~1.6 KB of A records
		many = append(many, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	u.records["big.example."] = many
	f, _ := newForwarder(u, newClock())
	for _, c := range []struct {
		name      string
		edns      int
		tcp       bool
		truncated bool
	}{
		{"UDP without EDNS (512 bytes)", 0, false, true},
		{"UDP with EDNS (1232 bytes)", 4096, false, true},
		{"TCP", 0, true, false},
	} {
		reply := f.answer(context.Background(), buildQuery(t, queryOptions{id: 1, name: "big.example.", edns: c.edns}), c.tcp)
		m := unpack(t, reply)
		if m.Truncated != c.truncated {
			t.Errorf("%s: truncated %v, want %v (%d bytes)", c.name, m.Truncated, c.truncated, len(reply))
		}
		if c.truncated && (len(m.Answers) != 0 || len(reply) > 512) {
			t.Errorf("%s: a truncated reply has %d answers, %d bytes", c.name, len(m.Answers), len(reply))
		}
		if !c.truncated && len(m.Answers) != 100 {
			t.Errorf("%s: %d answers, want 100", c.name, len(m.Answers))
		}
	}
}

func TestANewTunnelDropsUpstreamConnections(t *testing.T) {
	u := newUpstream()
	f, _ := newForwarder(u, newClock())
	id := "10.13.1.2"
	f.Tunnel = func() Tunnel { return Tunnel{Up: true, ID: id} }
	q := buildQuery(t, queryOptions{id: 1, name: "example.com."})
	f.answer(context.Background(), q, false)
	f.answer(context.Background(), q, false)
	if u.resets != 1 {
		t.Fatalf("%d resets for the first tunnel, want 1", u.resets)
	}
	id = "10.13.1.3"
	f.answer(context.Background(), q, false)
	if u.resets != 2 {
		t.Errorf("%d resets after a new tunnel, want 2", u.resets)
	}
}

// serve runs f on loopback UDP and TCP sockets and returns their address.
func serve(t *testing.T, f *Forwarder) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	pc, l := udpAndTCP(ctx, t)
	addr := pc.LocalAddr().String()
	var wg sync.WaitGroup
	wg.Go(func() { _ = f.serveUDP(ctx, pc) })
	wg.Go(func() { _ = f.serveTCP(ctx, l) })
	t.Cleanup(func() { cancel(); wg.Wait() })
	return addr
}

func TestServeUDPAndTCP(t *testing.T) {
	f, _ := newForwarder(newUpstream(), newClock())
	addr := serve(t, f)
	ctx := context.Background()

	conn, err := (&net.Dialer{}).DialContext(ctx, "udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(buildQuery(t, queryOptions{id: 11, name: "example.com."})); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if m := unpack(t, buf[:n]); m.ID != 11 || len(m.Answers) != 1 {
		t.Errorf("UDP reply %+v", m.Header)
	}

	// TCP: several queries on one connection.
	tc, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	for id := uint16(20); id < 23; id++ {
		if err := writeFramed(tc, buildQuery(t, queryOptions{id: id, name: "example.com."})); err != nil {
			t.Fatal(err)
		}
		reply, err := readFramed(tc)
		if err != nil {
			t.Fatal(err)
		}
		if m := unpack(t, reply); m.ID != id || len(m.Answers) != 1 {
			t.Errorf("TCP reply %+v", m.Header)
		}
	}
}

// At most maxInFlight UDP queries are asked upstream at once, and at most
// maxTCPConns TCP clients are served; the others wait for their turn.
func TestServeIsBounded(t *testing.T) {
	up, release := newUpstream(), make(chan struct{})
	up.answer = func([]byte) ([]byte, error) { <-release; return nil, errors.New("late") }
	f, _ := newForwarder(up, newClock())
	addr := serve(t, f)
	conn := dial(t, "udp4", addr)
	// In steps, so the socket's buffer never overflows.
	for id := uint16(1); id <= maxInFlight+20; id++ {
		if _, err := conn.Write(buildQuery(t, queryOptions{id: id, name: "example.com."})); err != nil {
			t.Fatal(err)
		}
		for wait := time.Now(); up.calls() < min(int(id), maxInFlight) && time.Since(wait) < 5*time.Second; {
			time.Sleep(100 * time.Microsecond)
		}
	}
	time.Sleep(50 * time.Millisecond) // for a query beyond the limit to arrive
	if n := up.calls(); n != maxInFlight {
		t.Errorf("%d UDP queries asked at once, want %d", n, maxInFlight)
	}
	close(release)

	f, _ = newForwarder(newUpstream(), newClock())
	addr = serve(t, f)
	ask := func(c net.Conn, wait time.Duration) error {
		_ = c.SetDeadline(time.Now().Add(wait))
		if err := writeFramed(c, buildQuery(t, queryOptions{id: 7, name: "example.com."})); err != nil {
			return err
		}
		_, err := readFramed(c)
		return err
	}
	var clients []net.Conn
	for i := range maxTCPConns {
		clients = append(clients, dial(t, "tcp4", addr))
		if err := ask(clients[i], 5*time.Second); err != nil {
			t.Fatalf("client %d: %v", i+1, err)
		}
	}
	waiting := dial(t, "tcp4", addr)
	if ask(waiting, 100*time.Millisecond) == nil {
		t.Errorf("client %d was served while %d others were connected", maxTCPConns+1, maxTCPConns)
	}
	_ = clients[0].Close() // its place goes to the waiting one
	_ = waiting.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := readFramed(waiting); err != nil {
		t.Errorf("the waiting client, after another left: %v", err)
	}
}

func dial(t *testing.T, network, addr string) net.Conn {
	t.Helper()
	c, err := (&net.Dialer{}).DialContext(context.Background(), network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestCanary(t *testing.T) {
	u := newUpstream()
	f, _ := newForwarder(u, newClock())
	var down atomic.Bool // the server's goroutines read it
	f.Tunnel = func() Tunnel { return Tunnel{Up: !down.Load(), ID: "10.13.1.2"} }
	addr := serve(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := Canary(ctx, addr); err != nil {
		t.Errorf("Canary through a working upstream: %v", err)
	}
	if err := Canary(ctx, addr); err != nil || u.calls() != 2 {
		t.Errorf("the second canary did not reach the upstream (%d queries, %v): it must never be cached", u.calls(), err)
	}
	u.mu.Lock()
	u.answer = func([]byte) ([]byte, error) { return nil, errors.New("blocked") }
	u.mu.Unlock()
	if err := Canary(ctx, addr); err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Errorf("Canary with a failing upstream = %v, want a SERVFAIL error", err)
	}
	down.Store(true)
	if err := Canary(ctx, addr); err == nil {
		t.Error("Canary passed with the tunnel down")
	}
}

// bind returns a Listener that binds addr, which piavpn never does in the
// core: "piavpn run" holds the sockets (cmd/piavpn).
func bind(addr string) Listener {
	return func() (net.PacketConn, net.Listener, error) {
		var lc net.ListenConfig
		pc, err := lc.ListenPacket(context.Background(), "udp4", addr)
		if err != nil {
			return nil, nil, err
		}
		l, err := lc.Listen(context.Background(), "tcp4", addr)
		if err != nil {
			_ = pc.Close()
			return nil, nil, err
		}
		return pc, l, nil
	}
}

func TestServeRetries(t *testing.T) {
	relistenDelay = 50 * time.Millisecond
	t.Cleanup(func() { relistenDelay = 30 * time.Second })
	// Hold the TCP side of a port, so listening fails until it is freed.
	busy, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := busy.Addr().String()
	f, logs := newForwarder(newUpstream(), newClock())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Serve(ctx, bind(addr)); close(done) }()
	waitFor(t, func() bool { return strings.Contains(logs.String(), "cannot listen") })
	_ = busy.Close()
	waitFor(t, func() bool { return strings.Contains(logs.String(), "DNS forwarder listening") })
	if err := Canary(context.Background(), addr); err != nil {
		t.Errorf("Canary after listening: %v", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after ctx ended")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCacheKeyFoldsASCIIOnly(t *testing.T) {
	key := func(name string) string { return query{question: questionFor(name)}.cacheKey() }
	if key("Example.COM.") != key("example.com.") {
		t.Error("ASCII case changes the key")
	}
	// The Kelvin sign and dotless I fold to k and i under Unicode rules.
	for _, name := range []string{"Kelvin.example.", "İnfo.example."} {
		if key(name) == key("kelvin.example.") || key(name) == key("info.example.") {
			t.Errorf("%q shares a cache key with an ASCII name", name)
		}
	}
}

// DNS names compare without case for ASCII letters only (RFC 4343): an
// answer for a name that is equal only by Unicode case folding is for
// another name (found by the security validation).
func TestSameQuestionFoldsASCIIOnly(t *testing.T) {
	q := func(name string) dnsmessage.Question {
		return dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	}
	if !sameQuestion(q("Example.COM."), q("example.com.")) {
		t.Error("ASCII case is not ignored")
	}
	if sameQuestion(q("example.com."), q("example.Kom.")) || sameQuestion(q("k.example."), q("K.example.")) {
		t.Error("a name equal only by Unicode case folding matched")
	}
}
