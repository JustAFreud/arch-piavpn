package pia

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/test/fakepia"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func service(t *testing.T, p *fakepia.Server) (*Service, *time.Time) {
	t.Helper()
	now := time.Now()
	clock := func() time.Time { return now }
	return &Service{
		HTTP: p.Web.Client(), ListURL: p.Web.URL + "/vpninfo/servers/v6", ListKey: p.ListKey,
		Cache:  ListCache{Path: filepath.Join(t.TempDir(), "serverlist"), Now: clock},
		Tokens: tokens(p), AddKeys: addKeyClient(p), Now: clock,
	}, &now
}

func TestServiceServerListCaching(t *testing.T) {
	p := fakepia.New(t)
	s, now := service(t, p)
	list, fromCache, err := s.ServerList(context.Background())
	if err != nil || fromCache || list.Regions[0].ID != fakepia.Region {
		t.Fatalf("first fetch: %v, cache=%v", err, fromCache)
	}
	if _, err := os.Stat(s.Cache.Path); err != nil {
		t.Errorf("not cached on disk: %v", err)
	}

	// Within 6 hours, the list in memory is reused even if PIA changes it.
	p.Lock()
	p.ServerList = []byte("broken")
	p.Unlock()
	if _, _, err := s.ServerList(context.Background()); err != nil {
		t.Errorf("within 6 h: %v", err)
	}

	// After 6 hours a download is tried; it fails, so the disk copy is used.
	*now = now.Add(listRefresh + time.Minute)
	list, fromCache, err = s.ServerList(context.Background())
	if err != nil || !fromCache || list.Regions[0].ID != fakepia.Region {
		t.Errorf("after 6 h with PIA broken: %v, cache=%v", err, fromCache)
	}

	// Once the copy is too old as well, there is nothing to use.
	*now = now.Add(listMaxAge)
	if _, _, err := s.ServerList(context.Background()); !errors.Is(err, ErrNoUsableCache) {
		t.Errorf("stale cache: err = %v", err)
	}
}

func TestServiceReportsAnUnwritableCache(t *testing.T) {
	p := fakepia.New(t)
	s, _ := service(t, p)
	s.Cache.Path = "/nonexistent/dir/serverlist"
	list, _, err := s.ServerList(context.Background())
	if list == nil || !errors.Is(err, ErrCacheNotSaved) {
		t.Errorf("list %v, err %v; want the list and ErrCacheNotSaved", list != nil, err)
	}
}

func TestServiceTokenAndAddKey(t *testing.T) {
	p := fakepia.New(t)
	s, _ := service(t, p)
	tok, err := s.Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := region(t, p)
	if _, err := s.AddKey(context.Background(), r.Servers.WireGuard[0], tok, wgtypes.Key{}); err != nil {
		t.Fatal(err)
	}
	s.InvalidateToken()
	if again, _ := s.Token(context.Background()); again.Value() == tok.Value() {
		t.Error("token not renewed after InvalidateToken")
	}
}
