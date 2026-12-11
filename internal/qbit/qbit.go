// Package qbit keeps qBittorrent's listening port equal to the forwarded port
// by setting it directly through qBittorrent's WebUI API, with an API key
// (qBittorrent 5.2 and later). It is optional (QBT_PUSH): qBittorrent's image
// normally reads the port from piavpn's control API itself. The push is for
// setups where that does not happen, and it also stops UPnP and random ports
// and binds qBittorrent to the tunnel.
//
// qBittorrent runs in piavpn's network namespace, so its WebUI is on
// 127.0.0.1: requests never leave the namespace.
package qbit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

// Settings are the preferences piavpn keeps in qBittorrent.
type Settings struct {
	ListenPort uint16 `json:"listen_port"`
	UPnP       bool   `json:"upnp"`
	RandomPort bool   `json:"random_port"`
	Interface  string `json:"current_network_interface"`
}

// Want is what qBittorrent should have for port: listen on it, on the
// tunnel only, with no UPnP or NAT-PMP (which would ask the LAN's router to
// open a port) and no random port at startup.
func Want(port uint16) Settings {
	return Settings{ListenPort: port, Interface: "wg0"}
}

// ErrRefused means qBittorrent refused the API key.
var ErrRefused = errors.New("qBittorrent refused the API key (HTTP 401/403); create one in its WebUI (Options, WebUI, API key) and put it in the qbt_api_key secret")

// maxBody caps qBittorrent's answers; its preferences are a few kilobytes.
const maxBody = 1 << 20

// Client calls qBittorrent's WebUI API.
type Client struct {
	BaseURL string // http://127.0.0.1:PORT, the WebUI's port in the container
	APIKey  config.Secret
	HTTP    *http.Client // nil: NewHTTPClient()
}

// NewHTTPClient is a client for the WebUI: short timeouts, and no
// redirects, so the API key is only ever sent to BaseURL.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Settings reads qBittorrent's current settings.
func (c *Client) Settings(ctx context.Context) (Settings, error) {
	var s Settings
	body, err := c.do(ctx, http.MethodGet, "/api/v2/app/preferences", nil)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(body, &s); err != nil {
		return s, fmt.Errorf("qBittorrent's preferences are not JSON: %w", err)
	}
	return s, nil
}

// Set changes qBittorrent's settings.
func (c *Client) Set(ctx context.Context, s Settings) error {
	js, err := json.Marshal(s)
	if err != nil {
		return err
	}
	form := url.Values{"json": {string(js)}}
	_, err = c.do(ctx, http.MethodPost, "/api/v2/app/setPreferences", strings.NewReader(form.Encode()))
	return err
}

// do sends one request with the API key. It sends no Origin or Referer, so
// qBittorrent's cross-site checks pass, and the Host is the WebUI's own
// address, which its Host header check accepts.
func (c *Client) do(ctx context.Context, method, path string, body io.Reader) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey.Value())
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	client := c.HTTP
	if client == nil {
		client = NewHTTPClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("qBittorrent's WebUI does not answer: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, ErrRefused
	case resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent:
		return nil, fmt.Errorf("qBittorrent answered %s to %s", resp.Status, path)
	case err != nil:
		return nil, fmt.Errorf("reading qBittorrent's answer: %w", err)
	}
	return data, nil
}

// Pusher keeps qBittorrent's settings at Want(port) while there is a
// forwarded port: at once when the port changes, and on a regular check, so
// a restarted or reconfigured qBittorrent is corrected too.
type Pusher struct {
	Client *Client
	Port   func() uint16 // the forwarded port while connected, else 0
	Log    *slog.Logger
	Now    func() time.Time // nil: time.Now
}

// How often Run looks at the port (cheap) and asks qBittorrent (one
// request; a second only when something must change).
var (
	pollInterval  = 5 * time.Second
	checkInterval = time.Minute
)

// How failures are logged: qBittorrent may still be starting, so a failure
// is logged once it has lasted failGrace (a refused API key at once), and
// then every failRepeat while it lasts.
const (
	failGrace  = 2 * time.Minute
	failRepeat = 10 * time.Minute
)

// Run pushes until ctx ends.
func (p *Pusher) Run(ctx context.Context) {
	var (
		synced    uint16    // the port qBittorrent was last confirmed to have
		lastCheck time.Time // when qBittorrent was last asked
		failures  failures
	)
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		now := p.now()
		port := p.Port()
		if port != 0 && (port != synced || now.Sub(lastCheck) >= checkInterval) {
			lastCheck = now
			changed, err := p.sync(ctx, port)
			switch {
			case ctx.Err() != nil:
				return
			case err != nil:
				synced = 0 // try again on the next poll
				if failures.failed(now, err) {
					p.Log.Warn("qBittorrent: cannot set its listening port; retrying", "port", port, "error", err)
				}
			default:
				if changed || failures.recovered() {
					p.Log.Info("qBittorrent: listening on the forwarded port", "port", port)
				}
				synced = port
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// failures decides when a run of failures is logged.
type failures struct {
	since  time.Time // zero while the last attempt succeeded
	logged time.Time // when the current run was last logged
}

// failed records a failure at now and reports whether to log it.
func (f *failures) failed(now time.Time, err error) bool {
	if f.since.IsZero() {
		f.since, f.logged = now, time.Time{}
	}
	due := now.Sub(f.since) >= failGrace || errors.Is(err, ErrRefused)
	if due && (f.logged.IsZero() || now.Sub(f.logged) >= failRepeat) {
		f.logged = now
		return true
	}
	return false
}

// recovered records a success and reports whether it ends a run of failures.
func (f *failures) recovered() bool {
	was := !f.since.IsZero()
	f.since = time.Time{}
	return was
}

// sync makes qBittorrent's settings Want(port), and reports whether it had
// to change them.
func (p *Pusher) sync(ctx context.Context, port uint16) (bool, error) {
	have, err := p.Client.Settings(ctx)
	if err != nil {
		return false, err
	}
	want := Want(port)
	if have == want {
		return false, nil
	}
	if err := p.Client.Set(ctx, want); err != nil {
		return false, err
	}
	// Read back: qBittorrent ignores settings it does not know or cannot
	// apply without an error.
	if have, err = p.Client.Settings(ctx); err != nil {
		return false, err
	}
	if have != want {
		return false, fmt.Errorf("qBittorrent did not take the settings: it has %+v", have)
	}
	return true, nil
}

func (p *Pusher) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}
