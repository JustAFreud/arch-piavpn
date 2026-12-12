package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

func useHedgeDelay(t *testing.T, d time.Duration) {
	old := hedgeDelay
	hedgeDelay = d
	t.Cleanup(func() { hedgeDelay = old })
}

func name(i int) string { return fmt.Sprintf("upstream %d", i) }

// silent never answers: an upstream whose packets are dropped.
func silent(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestFailoverPassesASilentUpstream(t *testing.T) {
	useHedgeDelay(t, 20*time.Millisecond)
	var f failover
	try := func(ctx context.Context, i int) ([]byte, error) {
		if i == 0 {
			return silent(ctx)
		}
		return []byte("answer"), nil
	}
	start := time.Now()
	answer, err := f.ask(context.Background(), 2, name, try)
	if err != nil || string(answer) != "answer" {
		t.Fatalf("ask = %q, %v", answer, err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v: waited on the silent upstream", took)
	}
	// The next query starts with the upstream that answered.
	if got := f.order(2); got[0] != 1 {
		t.Errorf("order = %v, want the one that answered first", got)
	}
}

func TestFailoverMovesOnAtOnceAfterAnError(t *testing.T) {
	useHedgeDelay(t, time.Hour) // only an error can start the next one
	var f failover
	try := func(_ context.Context, i int) ([]byte, error) {
		if i == 0 {
			return nil, errors.New("refused")
		}
		return []byte("answer"), nil
	}
	if answer, err := f.ask(context.Background(), 2, name, try); err != nil || string(answer) != "answer" {
		t.Fatalf("ask = %q, %v", answer, err)
	}
}

func TestFailoverKeepsASlowUpstream(t *testing.T) {
	useHedgeDelay(t, 10*time.Millisecond)
	var f failover
	var cancelled atomic.Bool
	try := func(ctx context.Context, i int) ([]byte, error) {
		if i == 0 {
			time.Sleep(50 * time.Millisecond) // slower than hedgeDelay, but answers
			return []byte("slow"), nil
		}
		_, err := silent(ctx)
		cancelled.Store(true)
		return nil, err
	}
	answer, err := f.ask(context.Background(), 2, name, try)
	if err != nil || string(answer) != "slow" {
		t.Fatalf("ask = %q, %v; want the slow upstream's answer", answer, err)
	}
	waitFor(t, cancelled.Load) // the other upstream is stopped
}

func TestFailoverReportsEveryError(t *testing.T) {
	var f failover
	try := func(_ context.Context, i int) ([]byte, error) { return nil, fmt.Errorf("failure %d", i) }
	_, err := f.ask(context.Background(), 3, name, try)
	for i := range 3 {
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("upstream %d: failure %d", i, i)) {
			t.Errorf("err = %v, want upstream %d's failure", err, i)
		}
	}
	if _, err := f.ask(context.Background(), 0, name, try); err == nil {
		t.Error("ask with no upstreams succeeded")
	}
}

func TestFailoverStopsAtTheDeadline(t *testing.T) {
	useHedgeDelay(t, 5*time.Millisecond)
	var f failover
	var running atomic.Int32
	try := func(ctx context.Context, _ int) ([]byte, error) {
		running.Add(1)
		defer running.Add(-1)
		return silent(ctx)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := f.ask(ctx, 3, name, try); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the deadline", err)
	}
	if n := running.Load(); n != 0 {
		t.Errorf("%d attempts still running after ask returned", n)
	}
}

func TestFailoverOrder(t *testing.T) {
	var f failover
	if got := fmt.Sprint(f.order(3)); got != "[0 1 2]" {
		t.Errorf("order = %s", got)
	}
	f.last.Store(2)
	if got := fmt.Sprint(f.order(3)); got != "[2 0 1]" {
		t.Errorf("order = %s", got)
	}
	// The list shrank (PIA's resolvers come with each connection).
	if got := fmt.Sprint(f.order(2)); got != "[0 1]" {
		t.Errorf("order = %s", got)
	}
}

func TestDoHPassesASilentUpstream(t *testing.T) {
	useHedgeDelay(t, 50*time.Millisecond)
	working, roots, _ := dohServer(t, answering(t))
	d := &DoH{
		Upstreams: []config.Upstream{upstream("192.0.2.1", "example.com"), upstream("192.0.2.2", "example.com")},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "192.0.2.1:443" {
				<-ctx.Done() // dropped packets: the dial hangs
				return nil, ctx.Err()
			}
			return (&net.Dialer{}).DialContext(ctx, network, working.Listener.Addr().String())
		},
		Roots: roots,
	}
	q := query{question: questionFor("example.com.")}
	msg, _ := q.upstreamQuery(5)
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	if _, err := d.Exchange(ctx, msg); err != nil {
		t.Errorf("Exchange = %v, want the second upstream's answer", err)
	}
}

func TestPlainPassesASilentServer(t *testing.T) {
	useHedgeDelay(t, 50*time.Millisecond)
	addr, _ := plainServer(t, false)
	// A UDP socket that reads and never answers.
	quiet, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = quiet.Close() }()
	p := &Plain{
		Servers: func() []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("10.0.0.242"), netip.MustParseAddr("10.0.0.243")}
		},
		Dial: func(ctx context.Context, network, to string) (net.Conn, error) {
			if to == "10.0.0.242:53" {
				return (&net.Dialer{}).DialContext(ctx, network, quiet.LocalAddr().String())
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	q := query{question: questionFor("example.com.")}
	msg, _ := q.upstreamQuery(9)
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	if _, err := p.Exchange(ctx, msg); err != nil {
		t.Errorf("Exchange = %v, want the second server's answer", err)
	}
}
