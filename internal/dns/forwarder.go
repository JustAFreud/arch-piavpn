package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/netutil"
)

const (
	queryTimeout = 4 * time.Second // glibc gives each try 5 s
	maxInFlight  = 256             // UDP queries answered at once
	maxTCPConns  = 32
	tcpIdle      = 10 * time.Second // a TCP client's time to send its next query
)

// Tunnel is what the forwarder needs to know of the tunnel.
type Tunnel struct {
	Up bool
	// ID changes with each connection (the tunnel's address): kept upstream
	// connections went through the previous one and are dropped.
	ID string
}

// Forwarder answers the namespace's DNS queries by sending them through the
// tunnel to Upstream. While the tunnel is down it answers SERVFAIL at once:
// it never falls back to a resolver outside the tunnel.
type Forwarder struct {
	Upstream Upstream
	Tunnel   func() Tunnel
	Log      *slog.Logger
	Now      func() time.Time // nil means time.Now

	cache cache

	mu           sync.Mutex
	tunnelID     string
	lastLog      time.Time // of the last upstream failure logged
	failures     int       // since then
	failingSince time.Time // the first failure since the last answer; zero while answering
	lastFailure  time.Time
}

// Answer returns the reply to one query, or nil when the query must be
// dropped. Over UDP (tcp false) a reply larger than the client takes is
// truncated, so the client asks again over TCP.
func (f *Forwarder) Answer(ctx context.Context, msg []byte, tcp bool) []byte {
	q, rcode, ok := parseQuery(msg)
	if !ok {
		return nil
	}
	if rcode != dnsmessage.RCodeSuccess {
		return q.refusal(rcode)
	}
	if !f.tunnelUp() {
		return q.refusal(dnsmessage.RCodeServerFailure)
	}
	limit := q.udpSize
	if tcp {
		limit = maxMessage
	}
	key := q.cacheKey()
	if m, ok := f.cache.get(key, f.now()); ok {
		return q.reply(m, limit)
	}
	m, err := f.ask(ctx, q)
	if err != nil {
		f.logFailure(err)
		return q.refusal(dnsmessage.RCodeServerFailure)
	}
	f.mu.Lock()
	f.failingSince, f.lastFailure = time.Time{}, time.Time{}
	f.mu.Unlock()
	f.cache.put(key, m, f.now())
	return q.reply(m, limit)
}

// ask sends q upstream and checks the answer.
func (f *Forwarder) ask(ctx context.Context, q query) (dnsmessage.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	id := randomID()
	out, err := q.upstreamQuery(id)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	raw, err := f.Upstream.Exchange(ctx, out)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	return checkAnswer(raw, id, q.question)
}

// tunnelUp reports whether the tunnel is up, and drops kept upstream
// connections when it is a new one.
func (f *Forwarder) tunnelUp() bool {
	t := f.Tunnel()
	f.mu.Lock()
	changed := t.ID != f.tunnelID
	f.tunnelID = t.ID
	if changed {
		f.failingSince, f.lastFailure = time.Time{}, time.Time{} // a new tunnel starts with a clean record
	}
	f.mu.Unlock()
	if changed {
		f.Upstream.Reset()
	}
	return t.Up
}

// FailingFor is how long every query sent upstream has failed: the time
// from the first failure to the latest, with no answer in between; 0 while
// they are answered, or before any was sent on this tunnel. It only grows
// while queries keep failing, not while nobody asks. The supervisor moves
// to another server when it lasts (see supervisor.dnsGrace).
func (f *Forwarder) FailingFor() time.Duration {
	t := f.Tunnel()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !t.Up || t.ID != f.tunnelID {
		return 0 // the record is of an earlier tunnel
	}
	return f.lastFailure.Sub(f.failingSince)
}

// logFailure logs upstream failures at most once a minute: a broken
// upstream must not flood the log. Query names are never logged.
func (f *Forwarder) logFailure(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures++
	now := f.now()
	if f.failingSince.IsZero() {
		f.failingSince = now
	}
	f.lastFailure = now
	if now.Sub(f.lastLog) >= time.Minute {
		f.Log.Warn("DNS: the upstream did not answer; queries get SERVFAIL", "error", err, "failures", f.failures)
		f.lastLog, f.failures = now, 0
	}
}

func (f *Forwarder) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// randomID is a query ID nobody can guess, so a forged answer is unlikely
// to match.
func randomID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	return binary.BigEndian.Uint16(b[:])
}

// ServeUDP answers queries on conn until ctx ends.
func (f *Forwarder) ServeUDP(ctx context.Context, conn net.PacketConn) error {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	slots := make(chan struct{}, maxInFlight)
	buf := make([]byte, maxMessage)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		msg := append([]byte(nil), buf[:n]...)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots }()
			if reply := f.Answer(ctx, msg, false); reply != nil {
				_, _ = conn.WriteTo(reply, addr)
			}
		}()
	}
}

// ServeTCP answers queries on connections from l until ctx ends.
func (f *Forwarder) ServeTCP(ctx context.Context, l net.Listener) error {
	l = netutil.LimitListener(l, maxTCPConns)
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go f.serveConn(ctx, conn)
	}
}

// serveConn answers one TCP client's queries, in order, until it is idle
// for tcpIdle.
func (f *Forwarder) serveConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	for {
		_ = conn.SetDeadline(time.Now().Add(tcpIdle))
		msg, err := readFramed(conn)
		if err != nil {
			return
		}
		reply := f.Answer(ctx, msg, true)
		if reply == nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(tcpIdle))
		if err := writeFramed(conn, reply); err != nil {
			return
		}
	}
}

// relistenDelay is the wait before trying again to listen.
var relistenDelay = 30 * time.Second

// Listener opens the forwarder's sockets: UDP and TCP, on one address.
type Listener func() (net.PacketConn, net.Listener, error)

// Listen returns a Listener that binds addr. piavpn itself never binds its
// DNS port in the core: "piavpn run" holds the sockets (cmd/piavpn).
func Listen(addr string) Listener {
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

// Serve answers on the sockets listen opens (UDP and TCP) until ctx ends.
// If it cannot open them, or they stop serving, it says so and tries again:
// DNS is needed, but the tunnel and the kill switch do not depend on it.
func (f *Forwarder) Serve(ctx context.Context, listen Listener) {
	for ctx.Err() == nil {
		err := f.serve(ctx, listen)
		if ctx.Err() != nil {
			return
		}
		f.Log.Error("DNS forwarder: cannot listen; retrying", "err", err, "retry_in", relistenDelay)
		select {
		case <-ctx.Done():
		case <-time.After(relistenDelay):
		}
	}
}

func (f *Forwarder) serve(ctx context.Context, listen Listener) error {
	pc, l, err := listen()
	if err != nil {
		return err
	}
	addr := pc.LocalAddr().String()
	f.Log.Info("DNS forwarder listening", "addr", addr)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- f.ServeUDP(ctx, pc) }()
	go func() { errs <- f.ServeTCP(ctx, l) }()
	err = <-errs // the first to stop stops the other
	cancel()
	if err2 := <-errs; err == nil {
		err = err2
	}
	if err == nil && ctx.Err() == nil {
		err = errors.New("stopped serving")
	}
	return err
}
