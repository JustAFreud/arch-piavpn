package supervisor

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
)

// Stop takes effect during a connection attempt, not after it (found by the
// security validation, B-002): a stop that arrived while the attempt waited
// for its handshake used to let the tunnel come up and bind a port.

// requestingTunnel runs onPeer the first time it is asked for its status
// with a peer configured: awaitHandshake's first look, during the attempt.
type requestingTunnel struct {
	*world
	onPeer func()
	once   sync.Once
}

func (t *requestingTunnel) Status() (netcfg.Status, error) {
	st, err := t.world.Status()
	if err == nil && st.HasPeer {
		t.once.Do(t.onPeer)
	}
	return st, err
}

// countingPF counts the port forwarder's calls; Tick blocks until its
// context ends when block is set (a port round that hangs).
type countingPF struct {
	*fakePF
	block           bool
	ticks, connects atomic.Int32
}

func (p *countingPF) Tick(ctx context.Context) {
	p.ticks.Add(1)
	if p.block {
		<-ctx.Done()
	}
}

func (p *countingPF) Connected(r pia.Region, s pia.Server) {
	p.connects.Add(1)
	p.fakePF.Connected(r, s)
}

// newStopWorld builds a supervisor whose tunnel calls onPeer during the
// first attempt (set onPeer before start).
func newStopWorld(t *testing.T, regions ...string) (*world, *Supervisor, *requestingTunnel, *countingPF) {
	t.Helper()
	w, base := newWorld(t, regions...) // base: only for its configuration
	pf := &countingPF{fakePF: &fakePF{port: 40001, now: w.clock}}
	tun := &requestingTunnel{world: w, onPeer: func() {}}
	s := New(base.cfg, firewall.Spec{InboundPorts: []uint16{8080}}, w, tun, w, pf,
		slog.New(slog.NewTextHandler(io.Discard, nil)), func(st Status) { w.statuses <- st })
	s.after, s.now = w.after, w.clock
	return w, s, tun, pf
}

// statesUntil collects the distinct states reported until want comes.
func (w *world) statesUntil(t *testing.T, want State) []State {
	t.Helper()
	var seen []State
	timeout := time.After(5 * time.Second)
	for {
		select {
		case st := <-w.statuses:
			if len(seen) == 0 || seen[len(seen)-1] != st.State {
				seen = append(seen, st.State)
			}
			if st.State == want {
				return seen
			}
		case <-timeout:
			t.Fatalf("state %s never came; states %v", want, seen)
		}
	}
}

func TestStopDuringTheAttemptNeverConnects(t *testing.T) {
	w, s, tun, pf := newStopWorld(t)
	tun.onPeer = s.Stop // the handshake is there at the next look
	start(t, s)
	seen := w.statesUntil(t, Stopped)
	for _, st := range seen {
		if st == Connected {
			t.Errorf("stopped during the attempt, yet the state went through CONNECTED: %v", seen)
		}
	}
	if n := pf.connects.Load() + pf.ticks.Load(); n != 0 {
		t.Errorf("the port forwarder was called %d times after the stop", n)
	}
	time.Sleep(50 * time.Millisecond) // let stopped() take the peer down
	w.mu.Lock()
	hasPeer := w.hasPeer
	w.mu.Unlock()
	if hasPeer || w.lastSpec().WGEndpoint.IsValid() {
		t.Errorf("stopped, but the peer (%v) or the endpoint (%v) is still there", hasPeer, w.lastSpec().WGEndpoint)
	}
}

// The attempt is cancelled, not run to its end: without a handshake it
// would wait the whole handshake timeout first.
func TestStopEndsTheHandshakeWaitAtOnce(t *testing.T) {
	w, s, tun, _ := newStopWorld(t)
	w.noHandshake = true
	var stoppedAt time.Time
	tun.onPeer = func() { stoppedAt = w.clock(); s.Stop() }
	start(t, s)
	waited := w.waitState(t, Stopped).Since.Sub(stoppedAt) // the fake clock runs on while stopped
	if waited >= handshakeTimeout {
		t.Errorf("the stop took %s (fake clock) to act; the handshake timeout is %s", waited, handshakeTimeout)
	}
}

// qBittorrent's image restarts the VPN with a stop and then a start. Both
// during an attempt: it still ends connected, to another server.
func TestStopAndStartDuringTheAttemptReconnectElsewhere(t *testing.T) {
	w, s, tun, _ := newStopWorld(t, "uk")
	w.ukServers = 2
	tun.onPeer = func() { s.Stop(); s.Start() }
	start(t, s)
	got := w.connectedServer(t)
	w.mu.Lock()
	first := w.peers[0].Endpoint
	w.mu.Unlock()
	if st := s.Status(); st.Endpoint == first {
		t.Errorf("connected to %s at %s, the server the interrupted attempt used", got, first)
	}
}

// A port round that hangs (PIA's API unreachable) ends at the stop, not at
// its one-minute timeout, and opens no port.
func TestStopEndsAPortRoundAtOnce(t *testing.T) {
	w, s, _, pf := newStopWorld(t)
	pf.block = true
	start(t, s)
	w.waitState(t, Connected)
	for pf.ticks.Load() == 0 { // the round is under way
		time.Sleep(time.Millisecond)
	}
	s.Stop()
	w.waitState(t, Stopped) // within 5 s of real time; the round's timeout is a minute
	time.Sleep(50 * time.Millisecond)
	if p := w.lastSpec().ForwardedPort; p != 0 {
		t.Errorf("port %d is open after the stop", p)
	}
}
