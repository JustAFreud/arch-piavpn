package pia

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/state"
)

// readLimited reads at most limit bytes of an HTTP response body, failing
// if there is more: PIA's answers are small, and an endless one must not
// exhaust memory.
func readLimited(resp *http.Response, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response is larger than %d bytes", limit)
	}
	return body, nil
}

// fetchServerList downloads and verifies the server list. It returns the raw
// bytes too, for the cache.
func fetchServerList(ctx context.Context, hc *http.Client, url string, key *rsa.PublicKey) (*ServerList, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("fetching the server list: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("fetching the server list: HTTP %d", resp.StatusCode)
	}
	raw, err := readLimited(resp, maxServerList)
	if err != nil {
		return nil, nil, fmt.Errorf("fetching the server list: %w", err)
	}
	list, err := parseSignedServerList(raw, key)
	if err != nil {
		return nil, nil, err
	}
	return list, raw, nil
}

// ListCache keeps the last verified server list in the state volume, so
// piavpn can connect when the list server is unreachable. A cached copy is
// used only while it is younger than listMaxAge, and its signature is checked
// again on every load.
type ListCache struct {
	Path string
	Now  func() time.Time // for tests; nil means time.Now
}

// listMaxAge is how long a cached server list stays usable.
const listMaxAge = 7 * 24 * time.Hour

// errNoUsableCache means there is no cached list, or it is too old.
var errNoUsableCache = errors.New("no usable cached server list")

// Load returns the cached list if it is fresh and correctly signed.
func (c ListCache) Load(key *rsa.PublicKey) (*ServerList, error) {
	info, err := os.Stat(c.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoUsableCache
	}
	if err != nil {
		return nil, err
	}
	if age := c.now().Sub(info.ModTime()); age > listMaxAge || age < -time.Hour {
		return nil, fmt.Errorf("%w: it was saved %s ago", errNoUsableCache, age.Round(time.Minute))
	}
	if info.Size() > maxServerList {
		return nil, fmt.Errorf("cached server list is larger than %d bytes", maxServerList)
	}
	raw, err := os.ReadFile(c.Path)
	if err != nil {
		return nil, err
	}
	list, err := parseSignedServerList(raw, key)
	if err != nil {
		return nil, fmt.Errorf("cached server list: %w", err)
	}
	return list, nil
}

// Save stores a verified raw list.
func (c ListCache) Save(raw []byte) error { return state.WriteFile(c.Path, raw, 0o600) }

func (c ListCache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}
