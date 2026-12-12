package pia

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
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

// FetchServerList downloads and verifies the server list. It returns the raw
// bytes too, for the cache.
func FetchServerList(ctx context.Context, hc *http.Client, url string, key *rsa.PublicKey) (*ServerList, []byte, error) {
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
	list, err := ParseSignedServerList(raw, key)
	if err != nil {
		return nil, nil, err
	}
	return list, raw, nil
}

// ListCache keeps the last verified server list in the state volume, so
// piavpn can connect when the list server is unreachable. A cached copy is
// used only while it is younger than MaxAge, and its signature is checked
// again on every load.
type ListCache struct {
	Path   string
	MaxAge time.Duration
	Now    func() time.Time // for tests; nil means time.Now
}

// DefaultListMaxAge is how long a cached server list stays usable.
const DefaultListMaxAge = 7 * 24 * time.Hour

// ErrNoUsableCache means there is no cached list, or it is too old.
var ErrNoUsableCache = errors.New("no usable cached server list")

// Load returns the cached list if it is fresh and correctly signed.
func (c ListCache) Load(key *rsa.PublicKey) (*ServerList, error) {
	info, err := os.Stat(c.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoUsableCache
	}
	if err != nil {
		return nil, err
	}
	if age := c.now().Sub(info.ModTime()); age > c.MaxAge || age < -time.Hour {
		return nil, fmt.Errorf("%w: it was saved %s ago", ErrNoUsableCache, age.Round(time.Minute))
	}
	if info.Size() > maxServerList {
		return nil, fmt.Errorf("cached server list is larger than %d bytes", maxServerList)
	}
	raw, err := os.ReadFile(c.Path)
	if err != nil {
		return nil, err
	}
	list, err := ParseSignedServerList(raw, key)
	if err != nil {
		return nil, fmt.Errorf("cached server list: %w", err)
	}
	return list, nil
}

// Save stores a verified raw list atomically: a crash leaves either the old
// file or the new one, never half of one.
func (c ListCache) Save(raw []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(c.Path), ".serverlist-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after a successful rename
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), c.Path)
}

func (c ListCache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}
