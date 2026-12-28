package portforward

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/state"
)

// fakeAPI grants ports from next (one per getSignature) and records calls.
type fakeAPI struct {
	next      []uint16
	lifetime  time.Duration
	now       func() time.Time
	sigErr    error // getSignature fails with this
	bindErr   error // bindPort fails with this
	signed    int
	bound     []string // payloads bound
	lastToken string
}

func (f *fakeAPI) GetSignature(_ context.Context, _ pia.Server, token config.Secret) (*pia.Grant, error) {
	f.lastToken = token.Value()
	if f.sigErr != nil {
		return nil, f.sigErr
	}
	f.signed++
	port := f.next[0]
	if len(f.next) > 1 {
		f.next = f.next[1:]
	}
	payload := "payload-" + time.Duration(port).String()
	return &pia.Grant{Port: port, Expires: f.now().Add(f.lifetime), Payload: config.NewSecret(payload), Signature: config.NewSecret("sig")}, nil
}

func (f *fakeAPI) BindPort(_ context.Context, _ pia.Server, g *pia.Grant) error {
	if f.bindErr != nil {
		return f.bindErr
	}
	f.bound = append(f.bound, g.Payload.Value())
	return nil
}

type fakeTokens struct{ invalidated int }

func (t *fakeTokens) Token(context.Context) (config.Secret, error) {
	return config.NewSecret("tok"), nil
}
func (t *fakeTokens) InvalidateToken() { t.invalidated++ }

var (
	region  = pia.Region{ID: "ca_vancouver"}
	server  = pia.Server{CN: "vancouver420", IP: netip.MustParseAddr("212.102.35.10")}
	server2 = pia.Server{CN: "vancouver421", IP: netip.MustParseAddr("192.0.2.11")}
)

type world struct {
	now    time.Time
	api    *fakeAPI
	tokens *fakeTokens
	store  *state.Store
}

func newWorld(t *testing.T) *world {
	w := &world{now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC), tokens: &fakeTokens{}}
	w.api = &fakeAPI{next: []uint16{40001, 40002, 40003}, lifetime: 60 * 24 * time.Hour, now: func() time.Time { return w.now }}
	w.store = &state.Store{Path: filepath.Join(t.TempDir(), "state.json")}
	return w
}

// manager is a new Manager on the world's state file, as after a restart.
func (w *world) manager() *Manager {
	return &Manager{
		API: w.api, Tokens: w.tokens, State: w.store, Reserved: []uint16{8080, 8000, 40002},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return w.now },
	}
}

func (w *world) savedPort(t *testing.T) uint16 {
	t.Helper()
	st, err := w.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	return st.Lease.Port
}

func TestGetsBindsAndKeepsBinding(t *testing.T) {
	w := newWorld(t)
	m := w.manager()
	m.Connected(region, server)
	m.Tick(context.Background())
	if st := m.Status(); st.Port != 40001 || !st.BoundAt.Equal(w.now) || st.LastError != "" {
		t.Fatalf("status %+v", st)
	}
	if w.api.signed != 1 || len(w.api.bound) != 1 || w.api.lastToken != "tok" || w.savedPort(t) != 40001 {
		t.Fatalf("signed %d, bound %v, saved %d", w.api.signed, w.api.bound, w.savedPort(t))
	}

	w.now = w.now.Add(BindInterval - time.Second)
	m.Tick(context.Background())
	if len(w.api.bound) != 1 {
		t.Error("bound again before the interval")
	}
	w.now = w.now.Add(time.Second)
	m.Tick(context.Background())
	if len(w.api.bound) != 2 || w.api.signed != 1 {
		t.Errorf("after the interval: bound %d times, signed %d", len(w.api.bound), w.api.signed)
	}
}

// The saved lease's server is used to connect to, outside the tunnel: the
// state file is not trusted more than the server list.
func TestLastServerIgnoresAnInvalidSavedServer(t *testing.T) {
	for name, bad := range map[string]pia.Server{
		"private address": {CN: server.CN, IP: netip.MustParseAddr("192.168.1.1")},
		"CGNAT address":   {CN: server.CN, IP: netip.MustParseAddr("100.64.0.1")},
		"name with a /":   {CN: "a/b", IP: server.IP},
	} {
		w := newWorld(t)
		first := w.manager()
		first.Connected(region, bad)
		first.Tick(context.Background())
		if r, s := w.manager().LastServer(); r != "" || s != (pia.Server{}) {
			t.Errorf("%s: LastServer = %s %+v", name, r, s)
		}
	}
}

// A restart reconnecting to the same server keeps the port; another server
// gets a new one.
func TestRestartKeepsThePort(t *testing.T) {
	w := newWorld(t)
	first := w.manager()
	first.Connected(region, server)
	first.Tick(context.Background())

	again := w.manager()
	if r, s := again.LastServer(); r != region.ID || s != server {
		t.Errorf("LastServer = %s %+v", r, s)
	}
	again.Connected(region, server)
	again.Tick(context.Background())
	if again.Status().Port != 40001 || w.api.signed != 1 || w.api.bound[1] != w.api.bound[0] {
		t.Errorf("after a restart: port %d, signed %d", again.Status().Port, w.api.signed)
	}

	moved := w.manager()
	moved.Connected(region, pia.Server{CN: server.CN, IP: server2.IP})
	if moved.grant != nil {
		t.Error("the lease was reused for the same name at another address")
	}

	other := w.manager()
	other.Connected(region, server2)
	other.Tick(context.Background())
	if other.Status().Port == 40001 || w.api.signed != 2 {
		t.Errorf("another server: port %d, signed %d", other.Status().Port, w.api.signed)
	}
}

func TestRenewsBeforeExpiry(t *testing.T) {
	w := newWorld(t)
	m := w.manager()
	m.Connected(region, server)
	m.Tick(context.Background())

	w.now = w.now.Add(60*24*time.Hour - renewBefore + time.Minute)
	m.Tick(context.Background())
	// 40002 is reserved, so the renewal takes two tries.
	for i := 0; i < 3 && m.Status().Port == 40001; i++ {
		w.now = w.now.Add(RetryMax)
		m.Tick(context.Background())
	}
	if st := m.Status(); st.Port != 40003 || w.savedPort(t) != 40003 {
		t.Errorf("after renewal: port %d, saved %d", st.Port, w.savedPort(t))
	}
}

// A short lease is kept for three quarters of its lifetime, not replaced
// at once for expiring within renewBefore.
func TestShortLease(t *testing.T) {
	w := newWorld(t)
	w.api.lifetime = 2 * time.Hour
	m := w.manager()
	m.Connected(region, server)
	m.Tick(context.Background())
	for i := 0; i < 5; i++ { // binds every 15 minutes, to 1h15
		w.now = w.now.Add(BindInterval)
		m.Tick(context.Background())
	}
	if w.api.signed != 1 || m.Status().Port != 40001 {
		t.Fatalf("after 1h15: signed %d, port %d", w.api.signed, m.Status().Port)
	}
	w.now = w.now.Add(BindInterval) // 1h30: three quarters
	m.Tick(context.Background())
	if w.api.signed != 2 {
		t.Errorf("not renewed after three quarters of its lifetime: signed %d", w.api.signed)
	}
}

// A port piavpn uses itself is never forwarded: a new grant or a saved
// lease with one is replaced.
func TestReservedPortIsReplaced(t *testing.T) {
	w := newWorld(t)
	w.api.next = []uint16{8080, 40001}
	m := w.manager()
	m.Connected(region, server)
	m.Tick(context.Background())
	if st := m.Status(); st.Port != 0 || st.LastError == "" || len(w.api.bound) != 0 {
		t.Fatalf("a reserved port was bound: %+v", st)
	}
	w.now = w.now.Add(RetryMin)
	m.Tick(context.Background())
	if m.Status().Port != 40001 {
		t.Errorf("port %d, want 40001", m.Status().Port)
	}

	// INBOUND_PORTS now includes the saved port.
	m2 := w.manager()
	m2.Reserved = append(m2.Reserved, 40001)
	w.api.next = []uint16{40003}
	m2.Connected(region, server)
	m2.Tick(context.Background())
	if m2.Status().Port != 40003 {
		t.Errorf("saved reserved port kept: %d", m2.Status().Port)
	}
}

// PIA refusing the lease (expired, unknown, port taken) means a new port;
// any other failure retries the same lease, backing off.
func TestBindFailures(t *testing.T) {
	refusals := map[string]error{
		"refused": &pia.BindError{Message: "port expired"},
		"409":     &pia.StatusError{Op: "bindPort", Status: 409},
		"401":     &pia.StatusError{Op: "bindPort", Status: 401},
	}
	for name, err := range refusals {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			m := w.manager()
			m.Connected(region, server)
			m.Tick(context.Background())
			w.api.bindErr, w.api.next = err, []uint16{40005}
			w.now = w.now.Add(BindInterval)
			m.Tick(context.Background())
			if w.savedPort(t) != 0 {
				t.Error("the refused lease is still saved")
			}
			w.api.bindErr = nil
			w.now = w.now.Add(RetryMin)
			m.Tick(context.Background())
			if w.api.signed != 2 || m.Status().Port != 40005 {
				t.Errorf("signed %d, port %d", w.api.signed, m.Status().Port)
			}
		})
	}

	t.Run("network error", func(t *testing.T) {
		w := newWorld(t)
		m := w.manager()
		m.Connected(region, server)
		m.Tick(context.Background())
		w.api.bindErr = errors.New("connection reset")
		w.now = w.now.Add(BindInterval)
		var waits []time.Duration
		for i := 0; i < 6; i++ {
			m.Tick(context.Background())
			waits = append(waits, m.nextAt.Sub(w.now))
			w.now = m.nextAt
		}
		want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
		for i := range want {
			if waits[i] != want[i] {
				t.Errorf("retry waits %v, want %v", waits, want)
				break
			}
		}
		if st := m.Status(); st.Port != 40001 || st.LastError == "" || w.savedPort(t) != 40001 || w.api.signed != 1 {
			t.Errorf("status %+v, saved %d, signed %d", st, w.savedPort(t), w.api.signed)
		}
		w.api.bindErr = nil
		m.Tick(context.Background())
		if st := m.Status(); st.LastError != "" || !st.BoundAt.Equal(w.now) {
			t.Errorf("after recovery: %+v", st)
		}
	})
}

func TestSignatureRejectedTokenIsRenewed(t *testing.T) {
	w := newWorld(t)
	w.api.sigErr = &pia.StatusError{Op: "getSignature", Status: 401}
	m := w.manager()
	m.Connected(region, server)
	m.Tick(context.Background())
	if w.tokens.invalidated != 1 || m.Status().LastError == "" {
		t.Errorf("invalidated %d, status %+v", w.tokens.invalidated, m.Status())
	}
}

func TestDisconnectedKeepsTheLease(t *testing.T) {
	w := newWorld(t)
	m := w.manager()
	m.Connected(region, server)
	m.Tick(context.Background())
	m.Disconnected()
	if st := m.Status(); st.Port != 0 {
		t.Errorf("status after disconnect: %+v", st)
	}
	m.Tick(context.Background()) // no server: nothing happens
	if len(w.api.bound) != 1 || w.savedPort(t) != 40001 {
		t.Errorf("bound %d, saved %d", len(w.api.bound), w.savedPort(t))
	}
}
