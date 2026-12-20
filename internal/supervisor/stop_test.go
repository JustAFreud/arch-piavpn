package supervisor

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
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
	// The first CONNECTED after the interrupted attempt counts. Later ones
	// do not: the fake clock runs hours ahead, so the supervisor soon moves
	// on again ("no forwarded port after 10m").
	got := w.waitState(t, Connected)
	w.mu.Lock()
	first := w.peers[0].Endpoint
	w.mu.Unlock()
	if got.Endpoint == first {
		t.Errorf("connected to %s at %s, the server the interrupted attempt used", got.Server, first)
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

// gatedPIA refuses the credentials, and holds every login from the n-th on
// until the test releases it: a request can then arrive while PIA is still
// answering. It records when each login started (fake clock), held ones
// included.
type gatedPIA struct {
	*world
	from             int
	mu               sync.Mutex
	logins           []time.Time
	entered, release chan struct{}
}

func newGatedPIA(w *world, from int) *gatedPIA {
	return &gatedPIA{world: w, from: from, entered: make(chan struct{}), release: make(chan struct{})}
}

func (g *gatedPIA) Token(ctx context.Context) (config.Secret, error) {
	g.mu.Lock()
	g.logins = append(g.logins, g.clock())
	n := len(g.logins)
	g.mu.Unlock()
	if n >= g.from {
		select {
		case g.entered <- struct{}{}:
		case <-ctx.Done():
			return config.Secret{}, ctx.Err()
		}
		select {
		case <-g.release:
		case <-ctx.Done():
			return config.Secret{}, ctx.Err() // cut short: the answer is lost
		}
	}
	return config.Secret{}, pia.ErrBadCredentials
}

// awaitLogin waits until a held login has started, and returns the start
// times of every login so far.
func (g *gatedPIA) awaitLogin(t *testing.T) []time.Time {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no login")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.logins)
}

// answer lets the held login return PIA's refusal. It fails the test if
// the login no longer waits for it: a request cut it short.
func (g *gatedPIA) answer(t *testing.T) {
	t.Helper()
	select {
	case g.release <- struct{}{}:
	case <-time.After(5 * time.Second):
		t.Fatal("the login was cut short; its answer was lost")
	}
}

// checkGaps fails the test if a login came less than the credentials wait
// after the refused one before it.
func checkGaps(t *testing.T, logins []time.Time) {
	t.Helper()
	for i := 1; i < len(logins); i++ {
		if gap := logins[i].Sub(logins[i-1]); gap < authRetryMin {
			t.Errorf("login %d came %s after the refused one before it; want at least %s", i+1, gap, authRetryMin)
		}
	}
}

// A request that arrives while PIA is refusing the credentials does not
// lose the refusal: the next login still waits the full 30-60 minutes. A
// client restarting the tunnel (stop, then start) during each retry could
// otherwise make piavpn log in about once a minute and get the account
// locked.
func TestRestartsDuringRefusedLoginsKeepTheAuthWait(t *testing.T) {
	w, _ := newWorld(t)
	g := newGatedPIA(w, 2) // the first refusal passes; every retry is held
	s := w.supervisor(g, nil)
	start(t, s)
	w.waitState(t, AuthFailed)
	for range 5 {
		g.awaitLogin(t)
		s.Stop()
		s.Start()
		g.answer(t)
	}
	logins := g.awaitLogin(t) // the sixth retry, held until the test ends
	if len(logins) != 7 {
		t.Fatalf("%d logins; want 7", len(logins))
	}
	checkGaps(t, logins)
}

// A stop during a refused login stops the tunnel, and keeps the refusal: a
// start soon after waits out the credentials wait in AUTH_FAILED. (Run is
// not used: the fake clock runs on while STOPPED, which would make any
// start a late one.)
func TestStopDuringARefusedLoginKeepsTheAuthWait(t *testing.T) {
	w, _ := newWorld(t)
	g := newGatedPIA(w, 1)
	s := w.supervisor(g, nil)
	s.set(Connecting, nil)
	done := make(chan struct{})
	go func() { s.connect(context.Background()); close(done) }()
	g.awaitLogin(t)
	s.Stop()
	g.answer(t)
	<-done
	if s.status.State != Stopped {
		t.Fatalf("state %s after the stop; want STOPPED", s.status.State)
	}
	if !s.now().Before(s.authRetryAt) {
		t.Fatal("the refusal was lost: no wait before the next login")
	}
	s.Start()
	s.applyRequests()
	if s.status.State != AuthFailed || s.status.LastError == "" {
		t.Errorf("after a start: %s %q; want AUTH_FAILED with the refusal", s.status.State, s.status.LastError)
	}
}
