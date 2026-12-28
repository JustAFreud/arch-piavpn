package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// world holds the fakes and a fake clock: waiting advances it instantly, so
// hours of backoff take no time.
type world struct {
	mu       sync.Mutex
	now      time.Time
	waits    []time.Duration
	specs    []firewall.Spec
	peers    []netcfg.Peer
	tooEarly bool // a peer was configured while the firewall was closed to it
	deconfig int
	// The tunnel: with a peer it handshakes continuously (LastHandshake is
	// always "now"), unless noHandshake (never) or silent (stopped at the
	// time silent was set).
	noHandshake bool
	silent      bool
	silentSince time.Time
	hasPeer     bool
	deleted     bool // wg0 does not exist
	created     int  // times wg0 was created
	// PIA
	tokenErr    error
	tokenCalls  []time.Time      // when Token was called (fake clock)
	addKeyErr   map[string]error // by region
	listErr     error
	invalidated int
	statuses    chan Status
	failPort    bool // the firewall refuses specs with a forwarded port
	ukServers   int  // WireGuard servers in uk (default 1)
}

func (w *world) Apply(_ context.Context, spec firewall.Spec) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failPort && spec.ForwardedPort != 0 {
		return errors.New("nft: busy")
	}
	spec.BootstrapIPs = slices.Clone(spec.BootstrapIPs)
	w.specs = append(w.specs, spec)
	return nil
}

func (w *world) EnsureInterface(int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.deleted {
		w.deleted = false
		w.created++
	}
	return nil
}

func (w *world) Configure(p netcfg.Peer) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.deleted {
		return errors.New("Link not found")
	}
	w.peers = append(w.peers, p)
	w.tooEarly = w.tooEarly || len(w.specs) == 0 || w.specs[len(w.specs)-1].WGEndpoint != p.Endpoint
	w.hasPeer = true
	return nil
}

func (w *world) Deconfigure() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.deconfig++
	w.hasPeer = false
	return nil
}

func (w *world) Status() (netcfg.Status, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.deleted {
		return netcfg.Status{}, errors.New("no such device")
	}
	st := netcfg.Status{HasPeer: w.hasPeer}
	switch {
	case !w.hasPeer || w.noHandshake:
	case w.silent:
		st.LastHandshake = w.silentSince
	default:
		st.LastHandshake = w.now
	}
	return st, nil
}

func region(id, ip string) pia.Region {
	r := pia.Region{ID: id, PortForward: true}
	r.Servers.WireGuard = []pia.Server{{IP: netip.MustParseAddr(ip), CN: id + "-1"}}
	r.Servers.Meta = r.Servers.WireGuard
	return r
}

func (w *world) ServerList(context.Context) (*pia.ServerList, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.listErr != nil {
		return nil, false, w.listErr
	}
	uk := region("uk", "203.0.113.1")
	for i := 2; i <= w.ukServers; i++ {
		uk.Servers.WireGuard = append(uk.Servers.WireGuard, pia.Server{IP: netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)}), CN: fmt.Sprintf("uk-%d", i)})
	}
	us := region("us", "203.0.113.4") // like PIA's US regions: no port forwarding
	us.PortForward = false
	return &pia.ServerList{Regions: []pia.Region{uk, region("nl", "203.0.113.2"), region("de", "203.0.113.3"), us}}, false, nil
}

func (w *world) Token(context.Context) (config.Secret, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tokenCalls = append(w.tokenCalls, w.now)
	return config.NewSecret("token"), w.tokenErr
}

func (w *world) InvalidateToken() { w.mu.Lock(); w.invalidated++; w.mu.Unlock() }

// AddKey fails with addKeyErr for the server's name, or for its region (the
// name's prefix: server "uk-1" is in region "uk").
func (w *world) AddKey(_ context.Context, s pia.Server, _ config.Secret, _ wgtypes.Key) (*pia.Peer, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if region, _, ok := strings.Cut(s.CN, "-"); ok {
		if err := w.addKeyErr[region]; err != nil {
			return nil, err
		}
	}
	if err := w.addKeyErr[s.CN]; err != nil {
		return nil, err
	}
	return &pia.Peer{Endpoint: netip.AddrPortFrom(s.IP, 1337), PeerIP: netip.MustParseAddr("10.13.1.2"), ServerVIP: netip.MustParseAddr("10.13.128.1")}, nil
}

func (w *world) after(d time.Duration) <-chan time.Time {
	w.mu.Lock()
	w.now = w.now.Add(d)
	w.waits = append(w.waits, d)
	w.mu.Unlock()
	c := make(chan time.Time, 1)
	c <- time.Time{}
	return c
}

func (w *world) clock() time.Time { w.mu.Lock(); defer w.mu.Unlock(); return w.now }

// newWorld builds the fakes and a supervisor; set up failures on the world,
// then call start.
func newWorld(t *testing.T, regions ...string) (*world, *Supervisor) {
	t.Helper()
	return newWorldPF(t, nil, regions...)
}

// newWorldPF is newWorld with a port forwarder (nil: off).
func newWorldPF(t *testing.T, pf PortForwarder, regions ...string) (*world, *Supervisor) {
	t.Helper()
	if len(regions) == 0 {
		regions = []string{"uk", "nl", "de"}
	}
	w := &world{now: time.Unix(1_800_000_000, 0), addKeyErr: map[string]error{}, statuses: make(chan Status, 10000)}
	return w, w.supervisor(w, pf, regions...)
}

// supervisor builds a supervisor on the world's fakes, with p in place of
// the world's PIA (to intercept its calls).
func (w *world) supervisor(p PIA, pf PortForwarder, regions ...string) *Supervisor {
	if len(regions) == 0 {
		regions = []string{"uk", "nl", "de"}
	}
	cfg := &config.Config{PIA: config.PIA{Regions: regions}, Network: config.Network{WGMTU: 1420},
		DNS: config.DNS{Mode: config.DNSModeDoH, Upstreams: []config.Upstream{{Addr: netip.MustParseAddr("9.9.9.9")}}}}
	s := New(cfg, firewall.Spec{InboundPorts: []uint16{8080}}, w, w, p, pf, slog.New(slog.NewTextHandler(io.Discard, nil)), func(st Status) { w.statuses <- st })
	s.after, s.now = w.after, w.clock
	return s
}

// start runs the supervisor until the test ends.
func start(t *testing.T, s *Supervisor) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

// waitState waits (in real time) until the supervisor reports a state, and
// returns that status. It fails the test if the state does not come.
func (w *world) waitState(t *testing.T, want State) Status {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case st := <-w.statuses:
			if st.State == want {
				return st
			}
		case <-timeout:
			t.Fatalf("state %s never came", want)
		}
	}
}

func TestConnectsToTheFirstRegion(t *testing.T) {
	w, s := newWorld(t)
	start(t, s)
	st := w.waitState(t, Connected)
	if st.Region != "uk" || st.Endpoint != netip.MustParseAddrPort("203.0.113.1:1337") || st.PeerIP != netip.MustParseAddr("10.13.1.2") {
		t.Errorf("status = %+v", st)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.peers) != 1 || w.peers[0].Endpoint != st.Endpoint || w.peers[0].PrivateKey == w.peers[0].PublicKey {
		t.Errorf("configured peers = %+v", w.peers)
	}
	// WireGuard sends its first handshake when the peer is configured, and the
	// next one only 5 s later.
	if w.tooEarly {
		t.Error("the peer was configured before the firewall opened to it: its first handshake is dropped")
	}
	// The firewall: the attempt starts closed, with an empty bootstrap set
	// (the bootstrap dialler adds each address it dials), and once connected
	// it is open to the endpoint only, with no bootstrap at all.
	first, last := w.specs[0], w.specs[len(w.specs)-1]
	if len(first.BootstrapIPs) != 0 || first.WGEndpoint.IsValid() {
		t.Errorf("first spec = %+v", first)
	}
	if last.WGEndpoint != st.Endpoint || len(last.BootstrapIPs) != 0 || !slices.Equal(last.InboundPorts, []uint16{8080}) {
		t.Errorf("connected spec = %+v", last)
	}
}

// AllowBootstrap opens an address once, however often it is asked, and the
// next connection attempt starts with an empty set again. While a tunnel is
// set up it opens nothing.
func TestAllowBootstrap(t *testing.T) {
	w, s := newWorld(t)
	ip := netip.MustParseAddr("198.51.100.7")
	for range 2 {
		if err := s.AllowBootstrap(ip); err != nil {
			t.Fatal(err)
		}
	}
	w.mu.Lock()
	if len(w.specs) != 1 || !slices.Equal(w.specs[0].BootstrapIPs, []netip.Addr{ip}) {
		t.Errorf("specs = %+v, want one, allowing %s", w.specs, ip)
	}
	w.mu.Unlock()
	start(t, s)
	w.waitState(t, Connected)
	w.mu.Lock()
	if len(w.specs[1].BootstrapIPs) != 0 {
		t.Errorf("the attempt started with bootstrap %v, want none", w.specs[1].BootstrapIPs)
	}
	applied := len(w.specs)
	w.mu.Unlock()

	// While connected, nothing opens the exception: the call goes through
	// the tunnel (cmd/piavpn).
	if err := s.AllowBootstrap(netip.MustParseAddr("198.51.100.8")); !errors.Is(err, ErrTunnelSet) {
		t.Errorf("connected: AllowBootstrap = %v, want ErrTunnelSet", err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.specs) != applied {
		t.Errorf("connected: the firewall was changed (%d specs, then %d): %+v", applied, len(w.specs), w.specs[len(w.specs)-1])
	}
	for _, spec := range w.specs {
		if spec.WGEndpoint.IsValid() && len(spec.BootstrapIPs) != 0 {
			t.Errorf("a spec with a tunnel endpoint also opens the bootstrap exception: %+v", spec)
		}
	}
}

func TestFailsOverToTheNextRegionAtOnce(t *testing.T) {
	w, s := newWorld(t)
	w.addKeyErr["uk"] = &pia.StatusError{Op: "addKey", Status: 503}
	start(t, s)
	if st := w.waitState(t, Connected); st.Region != "nl" {
		t.Errorf("connected to %s, want nl", st.Region)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, d := range w.waits {
		if d >= backoffMin*8/10 {
			t.Errorf("waited %s before trying the next region", d)
		}
	}
}

// When the tunnel was in the last region of the list, its failure is not the
// end of the round: the regions before it are tried at once.
func TestEveryRegionIsTriedBeforeTheBackoff(t *testing.T) {
	w, s := newWorld(t, "uk", "nl")
	w.addKeyErr["uk"] = &pia.StatusError{Op: "addKey", Status: 503}
	start(t, s)
	if st := w.waitState(t, Connected); st.Region != "nl" {
		t.Fatalf("connected to %s, want nl", st.Region)
	}
	w.mu.Lock()
	delete(w.addKeyErr, "uk")
	w.addKeyErr["nl"] = &pia.StatusError{Op: "addKey", Status: 503}
	w.waits = nil
	w.hasPeer = false // the tunnel is lost
	w.mu.Unlock()
	if st := w.waitState(t, Connected); st.Region != "uk" {
		t.Fatalf("connected to %s, want uk", st.Region)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, d := range w.waits {
		if d >= backoffMin*8/10 {
			t.Errorf("waited %s before trying uk", d)
		}
	}
}

func TestBacksOffWhenEveryRegionFails(t *testing.T) {
	w, s := newWorld(t)
	w.listErr = errors.New("unreachable")
	start(t, s)
	// Let several rounds pass.
	for range 6 {
		w.waitState(t, Connecting)
	}
	w.mu.Lock()
	var backoffs []time.Duration
	for _, d := range w.waits {
		if d >= backoffMin*8/10 {
			backoffs = append(backoffs, d)
		}
	}
	w.listErr = nil
	w.mu.Unlock()
	if len(backoffs) < 3 {
		t.Fatalf("backoffs %v", backoffs)
	}
	if backoffs[2] <= backoffs[0] {
		t.Errorf("backoff does not grow: %v", backoffs)
	}
	w.waitState(t, Connected) // recovers once the list is reachable
}

func TestBadCredentialsWaitLong(t *testing.T) {
	w, s := newWorld(t)
	w.tokenErr = pia.ErrBadCredentials
	start(t, s)
	st := w.waitState(t, AuthFailed)
	if st.LastError == "" {
		t.Error("no error in the status")
	}
	w.mu.Lock()
	w.tokenErr = nil
	w.mu.Unlock()
	w.waitState(t, Connected)
	w.mu.Lock()
	defer w.mu.Unlock()
	if !slices.ContainsFunc(w.waits, func(d time.Duration) bool { return d >= authRetryMin && d <= authRetryMax }) {
		t.Errorf("no 30-60 minute wait after bad credentials: %v", w.waits)
	}
}

func TestNoHandshakeMeansTheNextRegion(t *testing.T) {
	w, s := newWorld(t)
	w.noHandshake = true
	start(t, s)
	w.waitState(t, Connecting)
	w.waitState(t, Connecting) // a failed attempt reports the error
	w.mu.Lock()
	w.noHandshake = false
	deconfig := w.deconfig
	w.mu.Unlock()
	w.waitState(t, Connected)
	if deconfig == 0 {
		t.Error("the peer without a handshake was not removed")
	}
}

func TestStaleHandshakeReconnects(t *testing.T) {
	w, s := newWorld(t)
	start(t, s)
	w.waitState(t, Connected)
	w.mu.Lock()
	w.silent, w.silentSince = true, w.now // the server goes silent
	w.mu.Unlock()
	lost := w.waitState(t, Reconnecting)
	w.mu.Lock()
	// Stale at two checks in a row: no sooner, and no later.
	if d := lost.Since.Sub(w.silentSince); d <= StaleHandshake+checkInterval || d > StaleHandshake+2*checkInterval {
		t.Errorf("reconnected %s after the last handshake, want at the second check after %s", d, StaleHandshake)
	}
	w.silent = false
	w.mu.Unlock()
	st := w.waitState(t, Connected)
	if st.Region != "uk" {
		t.Errorf("reconnected to %s; the same region comes first", st.Region)
	}
}

func TestDeletedInterfaceIsRecreated(t *testing.T) {
	w, s := newWorld(t)
	start(t, s)
	w.waitState(t, Connected)
	w.mu.Lock()
	w.deleted, w.hasPeer = true, false
	w.mu.Unlock()
	w.waitState(t, Reconnecting)
	w.waitState(t, Connected)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.created != 1 {
		t.Errorf("wg0 created %d times after deletion, want 1", w.created)
	}
}

func TestAddKeyUnauthorizedRenewsTheToken(t *testing.T) {
	w, s := newWorld(t)
	w.addKeyErr["uk"] = &pia.StatusError{Op: "addKey", Status: 401}
	start(t, s)
	w.waitState(t, Connected)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.invalidated == 0 {
		t.Error("a rejected token was not invalidated")
	}
}

func TestCommands(t *testing.T) {
	w, s := newWorld(t)
	start(t, s)
	w.waitState(t, Connected)

	s.Stop()
	w.waitState(t, Stopped)
	time.Sleep(50 * time.Millisecond) // let stopped() clear the peer
	w.mu.Lock()
	last := w.specs[len(w.specs)-1]
	hasPeer := w.hasPeer
	w.mu.Unlock()
	if hasPeer || last.WGEndpoint.IsValid() {
		t.Errorf("stopped but the peer (%v) or endpoint (%v) is still there", hasPeer, last.WGEndpoint)
	}
	s.Reconnect() // ignored while stopped
	s.Start()
	w.waitState(t, Connected)

	s.Reconnect()
	w.waitState(t, Reconnecting)
	w.waitState(t, Connected)
}

func TestNoUsableRegion(t *testing.T) {
	w, s := newWorld(t, "atlantis")
	start(t, s)
	st := w.waitState(t, Connecting)
	for st.LastError == "" {
		st = w.waitState(t, Connecting)
	}
	if want := "none of PIA_REGIONS"; !strings.Contains(st.LastError, want) {
		t.Errorf("error %q, want %q", st.LastError, want)
	}
}

func TestBackoffBounds(t *testing.T) {
	for failures, want := range map[int]time.Duration{0: backoffMin, 1: 2 * backoffMin, 3: 8 * backoffMin, 100: backoffMax} {
		for range 50 {
			if d := backoff(failures); d < want*8/10 || d > want*12/10 {
				t.Fatalf("backoff(%d) = %s, want %s ±20%%", failures, d, want)
			}
		}
	}
}
