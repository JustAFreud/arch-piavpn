package qbit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

// testKey is made at runtime: no key-shaped strings in the repository.
var testKey = "qbt_" + rand.Text()

// fakeQbt is qBittorrent's WebUI API, as far as piavpn uses it (checked
// against qBittorrent 5.3: Bearer API keys, 403 without one, form-encoded
// "json" for setPreferences).
type fakeQbt struct {
	mu       sync.Mutex
	settings Settings
	other    map[string]any // preferences piavpn does not touch
	refuse   bool           // answer 403, as for a wrong key
	ignore   bool           // accept setPreferences but change nothing
	requests int
	bad      []string // what a request did that piavpn must never do
}

func newFakeQbt(t *testing.T) (*fakeQbt, *httptest.Server) {
	f := &fakeQbt{settings: Settings{ListenPort: 6881, UPnP: true}, other: map[string]any{"save_path": "/data"}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeQbt) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if r.Header.Get("Origin") != "" || r.Header.Get("Referer") != "" {
		f.bad = append(f.bad, "sent Origin or Referer")
	}
	if f.refuse || r.Header.Get("Authorization") != "Bearer "+testKey {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /api/v2/app/preferences":
		prefs := map[string]any{}
		for k, v := range f.other {
			prefs[k] = v
		}
		js, _ := json.Marshal(f.settings)
		_ = json.Unmarshal(js, &prefs)
		_ = json.NewEncoder(w).Encode(prefs)
	case "POST /api/v2/app/setPreferences":
		var s map[string]json.RawMessage
		if err := json.Unmarshal([]byte(r.PostFormValue("json")), &s); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		for k := range s {
			if k != "listen_port" && k != "upnp" && k != "random_port" && k != "current_network_interface" {
				f.bad = append(f.bad, "set "+k)
			}
		}
		if !f.ignore {
			_ = json.Unmarshal([]byte(r.PostFormValue("json")), &f.settings)
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeQbt) get() Settings {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings
}

func (f *fakeQbt) set(fn func(*fakeQbt)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func client(url string) *Client {
	return &Client{BaseURL: url, APIKey: config.NewSecret(testKey)}
}

func TestClientSetsAndReads(t *testing.T) {
	f, srv := newFakeQbt(t)
	c := client(srv.URL)
	ctx := context.Background()
	if err := c.Set(ctx, Want(41234)); err != nil {
		t.Fatal(err)
	}
	got, err := c.Settings(ctx)
	if err != nil || got != Want(41234) {
		t.Fatalf("Settings = %+v, %v", got, err)
	}
	f.set(func(f *fakeQbt) {
		if f.other["save_path"] != "/data" || len(f.bad) > 0 {
			t.Errorf("other preferences %v, mistakes %v", f.other, f.bad)
		}
	})
}

func TestClientErrors(t *testing.T) {
	f, srv := newFakeQbt(t)
	ctx := context.Background()

	wrong := client(srv.URL)
	wrong.APIKey = config.NewSecret("qbt_wrong")
	if _, err := wrong.Settings(ctx); !errors.Is(err, ErrRefused) {
		t.Errorf("wrong key: %v", err)
	}
	f.set(func(f *fakeQbt) { f.refuse = true })
	if err := client(srv.URL).Set(ctx, Want(1)); !errors.Is(err, ErrRefused) {
		t.Errorf("refused: %v", err)
	}
	if strings.Contains(ErrRefused.Error(), testKey) {
		t.Error("the error holds the key")
	}

	srv.Close()
	_, err := client(srv.URL).Settings(ctx)
	if err == nil || !strings.Contains(err.Error(), "does not answer") || strings.Contains(err.Error(), testKey) {
		t.Errorf("closed: %v", err)
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Store(true) }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer srv.Close()
	if _, err := client(srv.URL).Settings(context.Background()); err == nil || elsewhere.Load() {
		t.Errorf("err = %v, followed the redirect: %v", err, elsewhere.Load())
	}
}

func TestClientOddAnswers(t *testing.T) {
	ctx := context.Background()
	notJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }))
	defer notJSON.Close()
	if _, err := client(notJSON.URL).Settings(ctx); err == nil {
		t.Error("HTML accepted as preferences")
	}
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	defer broken.Close()
	if err := client(broken.URL).Set(ctx, Want(1)); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("500: %v", err)
	}
}

// pusher runs a Pusher against url with a clock the test moves, and
// returns the port it pushes, the clock, its log, and a stop function.
func pusher(t *testing.T, url string) (*atomic.Uint32, *clock, *logBuffer, func()) {
	t.Helper()
	oldPoll := pollInterval
	pollInterval = time.Millisecond
	t.Cleanup(func() { pollInterval = oldPoll })
	var port atomic.Uint32
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	logs := &logBuffer{}
	p := &Pusher{
		Client: client(url),
		Port:   func() uint16 { return uint16(port.Load()) }, //nolint:gosec // test ports fit
		Log:    slog.New(slog.NewTextHandler(logs, nil)),
		Now:    clk.now,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	return &port, clk, logs, func() { cancel(); <-done }
}

func TestPusherFollowsThePort(t *testing.T) {
	f, srv := newFakeQbt(t)
	port, clk, logs, stop := pusher(t, srv.URL)
	defer stop()

	time.Sleep(20 * time.Millisecond)
	if f.get() != (Settings{ListenPort: 6881, UPnP: true}) {
		t.Fatal("changed qBittorrent with no forwarded port")
	}
	// Each push is done once it is logged (the pusher reads back after
	// setting).
	listening := func(n int) func() bool {
		return func() bool { return strings.Count(logs.String(), "listening on the forwarded port") == n }
	}
	port.Store(41234)
	waitFor(t, "the first port", listening(1))
	if f.get() != Want(41234) {
		t.Fatalf("qBittorrent has %+v", f.get())
	}
	port.Store(50000)
	waitFor(t, "the new port", listening(2))
	if f.get() != Want(50000) {
		t.Fatalf("qBittorrent has %+v", f.get())
	}

	// Someone changes qBittorrent: the next check puts it back.
	f.set(func(f *fakeQbt) { f.settings.ListenPort, f.settings.UPnP = 7000, true })
	time.Sleep(20 * time.Millisecond)
	if f.get().ListenPort != 7000 {
		t.Fatal("checked before checkInterval")
	}
	clk.add(checkInterval)
	waitFor(t, "the correction", listening(3))
	if f.get() != Want(50000) {
		t.Fatalf("qBittorrent has %+v", f.get())
	}

	// A check that finds nothing to change only reads.
	f.set(func(f *fakeQbt) { f.requests = 0 })
	clk.add(checkInterval)
	waitFor(t, "a check", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.requests > 0
	})
	time.Sleep(20 * time.Millisecond)
	f.set(func(f *fakeQbt) {
		if f.requests != 1 {
			t.Errorf("a check with nothing to change made %d requests", f.requests)
		}
	})
	if !listening(3)() {
		t.Errorf("want 3 'listening' lines (two ports, one correction):\n%s", logs)
	}
	f.set(func(f *fakeQbt) {
		if len(f.bad) > 0 {
			t.Error(f.bad)
		}
	})
}

func TestPusherLogsARefusedKeyAtOnce(t *testing.T) {
	f, srv := newFakeQbt(t)
	f.set(func(f *fakeQbt) { f.refuse = true })
	port, clk, logs, stop := pusher(t, srv.URL)
	defer stop()
	port.Store(41234)
	waitFor(t, "the warning", func() bool { return strings.Contains(logs.String(), "refused the API key") })
	time.Sleep(20 * time.Millisecond)
	clk.add(failRepeat - time.Second)
	time.Sleep(20 * time.Millisecond)
	if n := strings.Count(logs.String(), "cannot set"); n != 1 {
		t.Errorf("%d warnings within failRepeat, want 1", n)
	}
	clk.add(time.Second)
	waitFor(t, "the repeat", func() bool { return strings.Count(logs.String(), "cannot set") == 2 })

	f.set(func(f *fakeQbt) { f.refuse = false })
	waitFor(t, "recovery", func() bool { return strings.Contains(logs.String(), "listening on the forwarded port") })
	if strings.Contains(logs.String(), testKey) {
		t.Error("the key is in the log")
	}
}

func TestPusherWaitsForAStartingQbittorrent(t *testing.T) {
	_, srv := newFakeQbt(t)
	srv.Close() // not answering yet
	port, clk, logs, stop := pusher(t, srv.URL)
	defer stop()
	port.Store(41234)
	time.Sleep(20 * time.Millisecond)
	clk.add(failGrace - time.Second)
	time.Sleep(20 * time.Millisecond)
	if logs.String() != "" {
		t.Fatalf("logged within the grace period:\n%s", logs)
	}
	clk.add(time.Second)
	waitFor(t, "the warning", func() bool { return strings.Contains(logs.String(), "does not answer") })
}

func TestPusherChecksQbittorrentTookIt(t *testing.T) {
	f, srv := newFakeQbt(t)
	f.set(func(f *fakeQbt) { f.ignore = true })
	port, clk, logs, stop := pusher(t, srv.URL)
	defer stop()
	port.Store(41234)
	time.Sleep(20 * time.Millisecond)
	clk.add(failGrace)
	waitFor(t, "the warning", func() bool { return strings.Contains(logs.String(), "did not take the settings") })
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}
