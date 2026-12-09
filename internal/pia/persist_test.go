package pia

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/state"
	"github.com/JustAFreud/arch-piavpn/test/fakepia"
)

func stateStore(t *testing.T) *state.Store {
	t.Helper()
	return &state.Store{Path: filepath.Join(t.TempDir(), "state.json")}
}

func issued(p *fakepia.Server) int {
	p.Lock()
	defer p.Unlock()
	return len(p.Tokens)
}

// A restart reuses the saved token, for the same account only, and never
// one PIA rejected or that is due for renewal.
func TestTokenSurvivesARestart(t *testing.T) {
	p := fakepia.New(t)
	store := stateStore(t)
	now := time.Now()
	source := func(user string) *TokenSource {
		ts := tokens(p)
		ts.State, ts.Now = store, func() time.Time { return now }
		if user != "" {
			ts.Username = config.NewSecret(user)
		}
		return ts
	}
	first, err := source("").Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	again, err := source("").Token(context.Background()) // "after a restart"
	if err != nil || again.Value() != first.Value() || issued(p) != 1 {
		t.Errorf("restart: token reused %v, issued %d", again.Value() == first.Value(), issued(p))
	}

	// Another username: the saved token is not used (the fake then refuses it).
	if _, err := source("p7654321").Token(context.Background()); !errors.Is(err, ErrBadCredentials) || issued(p) != 1 {
		t.Errorf("other account: err %v, issued %d", err, issued(p))
	}

	// Due for renewal: a new one.
	now = now.Add(tokenRefreshAfter + time.Minute)
	if _, err := source("").Token(context.Background()); err != nil || issued(p) != 2 {
		t.Errorf("old token: err %v, issued %d", err, issued(p))
	}

	// Rejected: dropped from the file too.
	s := source("")
	s.Invalidate()
	if st, _ := store.Load(); st.Token.Value.IsSet() {
		t.Error("an invalidated token is still saved")
	}
	if _, err := source("").Token(context.Background()); err != nil || issued(p) != 3 {
		t.Errorf("after invalidate: err %v, issued %d", err, issued(p))
	}
}

type stubResolver struct {
	addrs []netip.Addr
	err   error
}

func (s *stubResolver) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	return s.addrs, s.err
}

func TestCachedResolver(t *testing.T) {
	store := stateStore(t)
	now := time.Now()
	inner := &stubResolver{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.7")}}
	r := &CachedResolver{Resolver: inner, State: store, Now: func() time.Time { return now }}
	const name = "www.privateinternetaccess.com"

	if got, err := r.LookupIPv4(context.Background(), name); err != nil || len(got) != 1 {
		t.Fatalf("lookup: %v, %v", got, err)
	}
	inner.addrs, inner.err = nil, errors.New("DoH unreachable")
	if got, err := r.LookupIPv4(context.Background(), name); err != nil || got[0] != netip.MustParseAddr("203.0.113.7") {
		t.Errorf("DoH down: %v, %v; want the remembered address", got, err)
	}
	if _, err := r.LookupIPv4(context.Background(), "serverlist.piaservers.net"); err == nil {
		t.Error("an unknown name was answered")
	}
	now = now.Add(ResolvedMaxAge + time.Hour)
	if _, err := r.LookupIPv4(context.Background(), name); err == nil {
		t.Error("a remembered address older than ResolvedMaxAge was used")
	}
}
