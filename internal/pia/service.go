package pia

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// listRefresh is how often the server list is downloaded again at most.
const listRefresh = 6 * time.Hour

// Service is what the supervisor needs from PIA, with the caching rules
// applied: the server list is reused for 6 hours and falls back to the
// verified copy on disk; the token is reused until it is old or rejected.
type Service struct {
	HTTP    *http.Client // for PIA's web API (BootstrapHTTP)
	ListURL string
	ListKey *rsa.PublicKey
	Cache   ListCache
	Tokens  *TokenSource
	AddKeys *AddKeyClient
	Now     func() time.Time // for tests; nil means time.Now

	mu      sync.Mutex
	list    *ServerList
	fetched time.Time
}

// ServerList returns a recent verified server list. When the download
// fails, the cached copy is used if it is still young enough.
func (s *Service) ServerList(ctx context.Context) (list *ServerList, fromCache bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.list != nil && now.Sub(s.fetched) < listRefresh && !now.Before(s.fetched) {
		return s.list, false, nil
	}
	list, raw, err := fetchServerList(ctx, s.HTTP, s.ListURL, s.ListKey)
	if err == nil {
		s.list, s.fetched = list, now
		if serr := s.Cache.Save(raw); serr != nil {
			// Not fatal: the list in memory is good. Reported to the caller's log.
			return list, false, fmt.Errorf("%w (saving the cache failed: %w)", ErrCacheNotSaved, serr)
		}
		return list, false, nil
	}
	cached, cerr := s.Cache.Load(s.ListKey)
	if cerr != nil {
		return nil, false, fmt.Errorf("%w; and %w", err, cerr)
	}
	return cached, true, nil
}

// ErrCacheNotSaved accompanies a usable list whose cache copy could not be written.
var ErrCacheNotSaved = errors.New("server list downloaded")

// Token returns a login token.
func (s *Service) Token(ctx context.Context) (config.Secret, error) { return s.Tokens.Token(ctx) }

// InvalidateToken drops the token after PIA rejected it.
func (s *Service) InvalidateToken() { s.Tokens.Invalidate() }

// AddKey registers a WireGuard key with a server.
func (s *Service) AddKey(ctx context.Context, srv Server, token config.Secret, pub wgtypes.Key) (*Peer, error) {
	return s.AddKeys.AddKey(ctx, srv, token, pub)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
