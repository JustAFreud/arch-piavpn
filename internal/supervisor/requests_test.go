package supervisor

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/pia"
)

// connectedServer waits for the next CONNECTED status and returns its server.
func (w *world) connectedServer(t *testing.T) string {
	t.Helper()
	return w.waitState(t, Connected).Server
}

func TestStopThenStartMovesToAnotherServer(t *testing.T) {
	w, s := newWorld(t, "uk")
	w.ukServers = 2
	start(t, s)
	first := w.connectedServer(t)

	s.Stop()
	w.waitState(t, Stopped)
	if s.Running() {
		t.Error("Running() after Stop")
	}
	s.Start()
	if !s.Running() {
		t.Error("not Running() after Start")
	}
	if next := w.connectedServer(t); next == first {
		t.Errorf("start after stop reconnected to the same server %s", first)
	}
}

// qBittorrent's image restarts the VPN with a stop and, 5 s later, a start.
// If the supervisor is busy meanwhile (here: in a port-forwarding call), it
// must still reconnect.
func TestStopAndStartWhileBusyStillReconnect(t *testing.T) {
	w, s, pf := newPFWorld(t, 40001, "uk")
	w.ukServers = 2
	pf.busy = make(chan struct{})
	start(t, s)
	first := w.connectedServer(t) // then Tick blocks
	s.Stop()
	s.Start()
	close(pf.busy)
	w.waitState(t, Reconnecting)
	if next := w.connectedServer(t); next == first {
		t.Errorf("reconnected to the same server %s", first)
	}
}

func TestReconnectMovesToAnotherServer(t *testing.T) {
	w, s := newWorld(t, "uk")
	w.ukServers = 3
	start(t, s)
	server := w.connectedServer(t)
	for range 5 {
		s.Reconnect()
		w.waitState(t, Reconnecting)
		next := w.connectedServer(t)
		if next == server {
			t.Fatalf("reconnect stayed on %s", server)
		}
		server = next
	}
}

func TestPickServerAvoids(t *testing.T) {
	a := pia.Server{IP: netip.MustParseAddr("192.0.2.1"), CN: "a"}
	b := pia.Server{IP: netip.MustParseAddr("192.0.2.2"), CN: "b"}
	for range 50 {
		if got := pickServer([]pia.Server{a, b}, "a"); got.CN != "b" {
			t.Fatalf("picked %s, which is avoided", got.CN)
		}
	}
	for range 50 { // both avoided: the first is given up first
		if got := pickServer([]pia.Server{a, b}, "b", "a"); got.CN != "b" {
			t.Fatalf("picked %s, the last one to go back to", got.CN)
		}
	}
	if got := pickServer([]pia.Server{a}, "a"); got.CN != "a" {
		t.Errorf("the only server was not picked: %s", got.CN)
	}
}

// A requested connection starts no earlier than requestedAt (a minute
// after the previous one).
func TestRequestedConnectionsAreSpaced(t *testing.T) {
	w, s := newWorld(t)
	s.spaceRequests()
	if !s.requestedAt.Equal(w.now) {
		t.Errorf("the first request waits until %s, want now (%s)", s.requestedAt, w.now)
	}
	s.spaceRequests()
	for range 3 { // more requests during the wait do not make it longer
		s.spaceRequests()
	}
	if want := w.now.Add(requestGap); !s.requestedAt.Equal(want) {
		t.Errorf("the later requests wait until %s, want %s", s.requestedAt, want)
	}

	start(t, s)
	w.waitState(t, Connected)
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.waits) == 0 || w.waits[0] != requestGap {
		t.Errorf("waits %v; want %s before connecting", w.waits, requestGap)
	}
}

// Requests never shorten the wait after PIA refused the credentials: a
// client looping stop/start could otherwise get the account locked.
func TestRequestsDoNotShortenTheAuthWait(t *testing.T) {
	w, s := newWorld(t)
	w.tokenErr = pia.ErrBadCredentials
	start(t, s)
	w.waitState(t, AuthFailed)
	for range 3 {
		s.Reconnect()
		s.Stop()
		w.waitState(t, Stopped)
		s.Start()
		w.waitState(t, AuthFailed)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := 1; i < len(w.tokenCalls); i++ {
		if gap := w.tokenCalls[i].Sub(w.tokenCalls[i-1]); gap < authRetryMin {
			t.Errorf("token attempts %s apart; want at least %s", gap, authRetryMin)
		}
	}
}

func TestStartDuringTheAuthWaitShowsAuthFailed(t *testing.T) {
	w, s := newWorld(t)
	s.status.State = Stopped
	s.authRetryAt, s.authErr = w.now.Add(time.Hour), pia.ErrBadCredentials
	s.Start()
	if !s.applyRequests() || s.status.State != AuthFailed || s.status.LastError == "" {
		t.Errorf("state %s (%q); want AUTH_FAILED with the error", s.status.State, s.status.LastError)
	}
}

func TestRegionsWithoutPortForwarding(t *testing.T) {
	// Port forwarding off: a region without it is fine.
	w, s := newWorld(t, "us")
	start(t, s)
	if st := w.waitState(t, Connected); st.Region != "us" {
		t.Errorf("connected to %s, want us", st.Region)
	}

	// Port forwarding on: it is not usable.
	w, s = newWorldPF(t, &fakePF{}, "us")
	start(t, s)
	st := w.waitState(t, Connecting)
	for st.LastError == "" {
		st = w.waitState(t, Connecting)
	}
	if want := "online with port forwarding"; !strings.Contains(st.LastError, want) {
		t.Errorf("error %q, want %q", st.LastError, want)
	}
}

// The saved lease's server is preferred on every connection, but not right
// after a requested reconnect left it (the port then changes, by design).
func TestReconnectLeavesTheLeasesServer(t *testing.T) {
	w, s, pf := newPFWorld(t, 40001, "uk")
	w.ukServers = 3
	pf.lastRegion, pf.last = "uk", pia.Server{IP: netip.MustParseAddr("203.0.113.12"), CN: "uk-2"}
	start(t, s)
	if got := w.connectedServer(t); got != "uk-2" {
		t.Fatalf("connected to %s, want the lease's uk-2", got)
	}
	s.Reconnect()
	w.waitState(t, Reconnecting)
	if got := w.connectedServer(t); got == "uk-2" {
		t.Error("a requested reconnect stayed on the lease's server")
	}
}

// While another region fails too, a saved lease's server that is down is not
// the only one tried in its region: the next round picks another.
func TestDeadLeaseServerIsLeftForAnother(t *testing.T) {
	w, s, pf := newPFWorld(t, 40001, "uk", "nl")
	w.ukServers = 2
	pf.lastRegion, pf.last = "uk", pia.Server{IP: netip.MustParseAddr("203.0.113.12"), CN: "uk-2"}
	w.addKeyErr["uk-2"] = &pia.StatusError{Op: "addKey", Status: 503}
	w.addKeyErr["nl"] = &pia.StatusError{Op: "addKey", Status: 503}
	start(t, s)
	if got := w.connectedServer(t); got != "uk-1" {
		t.Errorf("connected to %s, want uk-1", got)
	}
}

// A server that a requested reconnect left stays left until another
// connection is up, also when the first attempts elsewhere fail: the saved
// lease would otherwise lead straight back to it.
func TestALeftServerStaysLeftAfterAFailedAttempt(t *testing.T) {
	w, s, pf := newPFWorld(t, 40001, "uk")
	w.ukServers = 2 // as PIA's list has for many regions
	pf.lastRegion, pf.last = "uk", pia.Server{IP: netip.MustParseAddr("203.0.113.12"), CN: "uk-2"}
	start(t, s)
	if got := w.connectedServer(t); got != "uk-2" {
		t.Fatalf("connected to %s, want the lease's uk-2", got)
	}
	w.mu.Lock()
	w.addKeyErr["uk-1"] = &pia.StatusError{Op: "addKey", Status: 503}
	w.mu.Unlock()
	s.Reconnect()
	w.waitState(t, Reconnecting)
	for { // the first attempt fails
		if st := w.waitState(t, Connecting); st.LastError != "" {
			break
		}
	}
	w.mu.Lock()
	clear(w.addKeyErr)
	w.mu.Unlock()
	if got := w.connectedServer(t); got == "uk-2" {
		t.Error("back on the server the reconnect left")
	}
}
