package supervisor

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/portforward"
)

// fakePF forwards port while connected, and remembers last as the saved
// lease's server.
type fakePF struct {
	mu          sync.Mutex
	port        uint16
	lastRegion  string     // the saved lease's region
	last        pia.Server // and server
	connected   []string   // servers, in order
	disconnects int
	busy        chan struct{} // if set, Tick blocks until it is closed
	now         func() time.Time
	unbound     bool // no port, as when PIA's port forwarding fails
	stale       bool // a port whose last bind is old
}

func (f *fakePF) Connected(_ pia.Region, s pia.Server) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.connected = append(f.connected, s.CN)
}

func (f *fakePF) Disconnected() { f.mu.Lock(); f.disconnects++; f.mu.Unlock() }

func (f *fakePF) Tick(context.Context) {
	if f.busy != nil {
		<-f.busy
	}
}

func (f *fakePF) Status() portforward.Status {
	f.mu.Lock()
	down, unbound, stale, port, now := len(f.connected) == f.disconnects, f.unbound, f.stale, f.port, f.now
	f.mu.Unlock() // the clock takes the world's lock, which tests hold while taking this one
	if now == nil {
		now = time.Now
	}
	switch {
	case down:
		return portforward.Status{}
	case unbound:
		return portforward.Status{LastError: "getSignature: HTTP 503"}
	case stale:
		return portforward.Status{Port: port, BoundAt: now().Add(-time.Hour)}
	}
	return portforward.Status{Port: port, BoundAt: now()} // bound just now: the test clock runs fast
}

func (f *fakePF) LastServer() (string, pia.Server) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastRegion, f.last
}

// newPFWorld is newWorld with a fake port forwarder of port.
func newPFWorld(t *testing.T, port uint16, regions ...string) (*world, *Supervisor, *fakePF) {
	t.Helper()
	pf := &fakePF{port: port}
	w, s := newWorldPF(t, pf, regions...)
	pf.now = w.clock // before start: no lock needed
	return w, s, pf
}

// waitPort waits until the status reports a forwarded port (0: one with an
// error) and returns it.
func (w *world) waitPort(t *testing.T, want uint16) Status {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case st := <-w.statuses:
			if st.State == Connected && st.Port != nil && st.Port.Port == want && (want != 0 || st.Port.LastError != "") {
				return st
			}
		case <-timeout:
			t.Fatalf("port %d never reported", want)
		}
	}
}

func (w *world) lastSpec() firewall.Spec {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.specs[len(w.specs)-1]
}

// The port opens on the firewall once connected, and closes before the
// next connection; the status reports it.
func TestForwardsThePortWhileConnected(t *testing.T) {
	w, s, pf := newPFWorld(t, 40001)
	start(t, s)
	st := w.waitPort(t, 40001)
	if !st.PortForwarding {
		t.Error("the status does not say port forwarding is on")
	}
	if spec := w.lastSpec(); spec.ForwardedPort != 40001 || !spec.WGEndpoint.IsValid() {
		t.Errorf("firewall %+v", spec)
	}
	w.mu.Lock()
	opened := len(w.specs) // what follows is after the port was open
	w.mu.Unlock()

	s.Reconnect()
	w.waitState(t, Connecting)
	w.waitPort(t, 40001)
	w.mu.Lock()
	defer w.mu.Unlock()
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.disconnects != 1 || len(pf.connected) != 2 {
		t.Errorf("disconnects %d, connections %v", pf.disconnects, pf.connected)
	}
	// The port closes with the old connection, and stays closed until the new
	// one's endpoint is set.
	for _, spec := range w.specs[opened:] {
		if !spec.WGEndpoint.IsValid() && spec.ForwardedPort != 0 {
			t.Errorf("port %d stayed open between connections", spec.ForwardedPort)
		}
	}
	if len(w.specs) == opened {
		t.Error("the firewall was never closed between connections")
	}
}

// The saved lease's server is preferred, so a restart keeps the port, even
// when the current list does not name it (PIA's names a rotating subset);
// but not after an attempt on it failed.
func TestPrefersTheLastServer(t *testing.T) {
	saved := pia.Server{CN: "uk-9", IP: netip.MustParseAddr("203.0.113.99")} // not in the list
	w, s, pf := newPFWorld(t, 40001, "uk")
	w.ukServers = 3
	pf.lastRegion, pf.last = "uk", saved
	start(t, s)
	if st := w.waitState(t, Connected); st.Server != "uk-9" || st.Endpoint.Addr() != saved.IP {
		t.Errorf("connected to %s at %s, want uk-9 at %s", st.Server, st.Endpoint, saved.IP)
	}

	w2, s2, pf2 := newPFWorld(t, 40001, "uk")
	w2.ukServers = 3
	w2.addKeyErr["uk-9"] = &pia.StatusError{Op: "addKey", Status: 503}
	pf2.lastRegion, pf2.last = "uk", saved
	start(t, s2)
	if st := w2.waitState(t, Connected); st.Server == "uk-9" {
		t.Errorf("connected to the failing server")
	}

	// A lease from another region is not used for this one.
	w3, s3, pf3 := newPFWorld(t, 40001, "nl")
	pf3.lastRegion, pf3.last = "uk", saved
	start(t, s3)
	if st := w3.waitState(t, Connected); st.Server != "nl-1" {
		t.Errorf("connected to %s, want nl-1", st.Server)
	}
}

// When the firewall cannot open the port, the status says so and it is
// retried; the tunnel stays up.
func TestForwardedPortFirewallFailure(t *testing.T) {
	w, s, _ := newPFWorld(t, 40001)
	w.failPort = true
	start(t, s)
	st := w.waitPort(t, 0)
	if !strings.Contains(st.Port.LastError, "firewall") {
		t.Errorf("port status %+v", st.Port)
	}
	w.mu.Lock()
	w.failPort = false
	w.mu.Unlock()
	w.waitPort(t, 40001)
}

func TestNoPortForwarding(t *testing.T) {
	w, s := newWorld(t)
	start(t, s)
	if st := w.waitState(t, Connected); st.PortForwarding || st.Port != nil {
		t.Errorf("status %+v", st)
	}
}

// A server whose port forwarding keeps failing is left for another, but
// no more than once per recoverGap.
func TestNoPortMeansAnotherServer(t *testing.T) {
	w, s, pf := newPFWorld(t, 40001)
	w.ukServers = 3
	pf.unbound = true
	start(t, s)
	first := w.waitState(t, Connected)
	st := w.waitState(t, Reconnecting)
	if !strings.Contains(st.LastError, "no forwarded port after 10m0s") {
		t.Errorf("reason %q", st.LastError)
	}
	// The statuses carry the fake clock's times; the clock itself runs on.
	if gap := st.Since.Sub(first.Since); gap < portGrace {
		t.Errorf("left after %v, before portGrace", gap)
	}
	second := w.waitState(t, Connected)
	if second.Server == first.Server {
		t.Errorf("connected to %s again: want another server", second.Server)
	}
	again := w.waitState(t, Reconnecting)
	if gap := again.Since.Sub(st.Since); gap < recoverGap {
		t.Errorf("moved again after %v, before recoverGap", gap)
	}
}

func TestStaleBindMeansAnotherServer(t *testing.T) {
	w, s, pf := newPFWorld(t, 40001)
	start(t, s)
	w.waitPort(t, 40001)
	pf.mu.Lock()
	pf.stale = true
	pf.mu.Unlock()
	st := w.waitState(t, Reconnecting)
	if !strings.Contains(st.LastError, "forwarded port 40001 not renewed") {
		t.Errorf("reason %q", st.LastError)
	}
}

func TestFailingDNSMeansAnotherServer(t *testing.T) {
	w, s, _ := newPFWorld(t, 40001)
	var failing atomic.Int64 // nanoseconds
	s.WatchDNS(func() time.Duration { return time.Duration(failing.Load()) })
	start(t, s)
	w.waitPort(t, 40001)
	failing.Store(int64(dnsGrace - time.Second))
	for range 20 { // many checks, none of which moves
		w.waitPort(t, 40001)
	}
	failing.Store(int64(dnsGrace))
	st := w.waitState(t, Reconnecting)
	if !strings.Contains(st.LastError, "DNS through this server has failed for 5m0s") {
		t.Errorf("reason %q", st.LastError)
	}
}

func TestHealthyConnectionStays(t *testing.T) {
	w, s, _ := newPFWorld(t, 40001)
	s.WatchDNS(func() time.Duration { return 0 })
	start(t, s)
	w.waitState(t, Connected)
	start := w.clock()
	for w.clock().Sub(start) < 2*recoverGap {
		st := w.waitPort(t, 40001)
		if st.State != Connected {
			t.Fatalf("state %s", st.State)
		}
	}
}
