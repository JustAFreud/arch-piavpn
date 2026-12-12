package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/portforward"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

// fakeGateway records what the API asks of the tunnel.
type fakeGateway struct {
	mu                        sync.Mutex
	st                        supervisor.Status
	stopped                   bool
	stops, starts, reconnects int
}

func (g *fakeGateway) Status() supervisor.Status { g.mu.Lock(); defer g.mu.Unlock(); return g.st }
func (g *fakeGateway) Running() bool             { g.mu.Lock(); defer g.mu.Unlock(); return !g.stopped }
func (g *fakeGateway) Stop()                     { g.mu.Lock(); g.stopped = true; g.stops++; g.mu.Unlock() }
func (g *fakeGateway) Start()                    { g.mu.Lock(); g.stopped = false; g.starts++; g.mu.Unlock() }
func (g *fakeGateway) Reconnect()                { g.mu.Lock(); g.reconnects++; g.mu.Unlock() }

func (g *fakeGateway) calls() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stops + g.starts + g.reconnects
}

// connected is a status with forwarded port 47317.
func connected() supervisor.Status {
	return supervisor.Status{State: supervisor.Connected, Region: "ca_vancouver", PortForwarding: true,
		Port: &portforward.Status{Port: 47317}}
}

// logBuffer collects log output; safe for concurrent use.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *logBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func newServer(g *fakeGateway, logs io.Writer) *Server {
	if logs == nil {
		logs = io.Discard
	}
	return &Server{Gateway: g, Configured: []string{"ca_vancouver"}, Log: slog.New(slog.NewTextHandler(logs, nil))}
}

// do sends one request to h, as a local client would, and returns the
// status and body.
func do(t *testing.T, h http.Handler, method, path, body string, edit ...func(*http.Request)) (int, string) {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), method, "http://127.0.0.1:8000"+path, strings.NewReader(body))
	for _, e := range edit {
		e(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func TestControlAPIRoutes(t *testing.T) {
	g := &fakeGateway{st: connected()}
	h := newServer(g, nil).ControlAPI()
	for _, c := range []struct {
		method, path string
		code         int
		body         string // a prefix of the body; "" to skip
	}{
		{"GET", "/v1/vpn/status", 200, `{"status":"running"}`},
		{"GET", "/v1/portforward", 200, `{"port":47317}`},
		{"GET", "/v1/openvpn/portforwarded", 200, `{"port":47317}`},
		{"GET", "/v1/publicip/ip", 200, `{"city":"","country":"","public_ip":"","region":"ca_vancouver"}`},
		{"HEAD", "/v1/portforward", 200, ""},
		// Exact routes only.
		{"GET", "/v1/portforward/", 404, ""},
		{"GET", "/v1/vpn", 404, ""},
		{"GET", "/", 404, ""},
		{"GET", "/v1/updater/status", 404, ""},
		{"POST", "/v1/vpn/status", 405, ""},
		{"DELETE", "/v1/portforward", 405, ""},
	} {
		code, body := do(t, h, c.method, c.path, "")
		if code != c.code || !strings.HasPrefix(body, c.body) {
			t.Errorf("%s %s = %d %q, want %d %q", c.method, c.path, code, body, c.code, c.body)
		}
	}
	if g.calls() != 0 {
		t.Error("reading changed the tunnel")
	}
}

func TestPortIsZeroUntilConnectedAndBound(t *testing.T) {
	for name, st := range map[string]supervisor.Status{
		"connecting":           {State: supervisor.Connecting, PortForwarding: true},
		"connected, not bound": {State: supervisor.Connected, PortForwarding: true},
		"port forwarding off":  {State: supervisor.Connected},
		"stopped":              {State: supervisor.Stopped, Port: &portforward.Status{Port: 47317}},
	} {
		h := newServer(&fakeGateway{st: st}, nil).ControlAPI()
		if code, body := do(t, h, "GET", "/v1/portforward", ""); code != 200 || body != "{\"port\":0}\n" {
			t.Errorf("%s: %d %q, want port 0", name, code, body)
		}
	}
}

// The requests qBittorrent's image sends (its portset.sh), byte for byte
// where it matters: a multi-line JSON body, then a one-line one.
func TestQBittorrentImageRestartsTheVPN(t *testing.T) {
	g := &fakeGateway{st: connected()}
	h := newServer(g, nil).ControlAPI()
	json := func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }

	code, body := do(t, h, "PUT", "/v1/vpn/status", "{\n      \"status\": \"stopped\"\n    }", json)
	if code != 200 || g.stops != 1 {
		t.Fatalf("stop: %d %q, stops %d", code, body, g.stops)
	}
	if _, body := do(t, h, "GET", "/v1/vpn/status", ""); body != "{\"status\":\"stopped\"}\n" {
		t.Errorf("status after stop = %q", body)
	}
	code, body = do(t, h, "PUT", "/v1/vpn/status", `{"status": "running"}`, json)
	if code != 200 || g.starts != 1 {
		t.Fatalf("start: %d %q, starts %d", code, body, g.starts)
	}
	if _, body := do(t, h, "GET", "/v1/vpn/status", ""); body != "{\"status\":\"running\"}\n" {
		t.Errorf("status after start = %q", body)
	}
}

func TestPutVPNStatusRejectsBadBodies(t *testing.T) {
	g := &fakeGateway{st: connected()}
	h := newServer(g, nil).ControlAPI()
	for body, code := range map[string]int{
		``:                               400,
		`stopped`:                        400,
		`{"status":"paused"}`:            400,
		`{"status":1}`:                   400,
		`{"status":"Stopped"}`:           400,
		`[{"status":"stopped"}]`:         400,
		strings.Repeat(" ", 2000) + `{}`: 413,
	} {
		if got, _ := do(t, h, "PUT", "/v1/vpn/status", body); got != code {
			t.Errorf("body %.40q: %d, want %d", body, got, code)
		}
	}
	if g.calls() != 0 {
		t.Error("a bad body changed the tunnel")
	}
	// Other fields are ignored, as gluetun does.
	if got, _ := do(t, h, "PUT", "/v1/vpn/status", `{"status":"stopped","extra":true}`); got != 200 || g.stops != 1 {
		t.Errorf("extra field: %d, stops %d", got, g.stops)
	}
}

func TestBasicAuth(t *testing.T) {
	logs := &logBuffer{}
	g := &fakeGateway{st: connected()}
	s := newServer(g, logs)
	s.Username, s.Password = "qbit", config.NewSecret("abcdefghij12")
	h := s.ControlAPI()

	for name, edit := range map[string]func(*http.Request){
		"none":          func(*http.Request) {},
		"wrong":         func(r *http.Request) { r.SetBasicAuth("qbit", "abcdefghij13") },
		"wrong user":    func(r *http.Request) { r.SetBasicAuth("qbi", "abcdefghij12") },
		"extra colon":   func(r *http.Request) { r.SetBasicAuth("qbit:abcdefghij12", "") },
		"bearer":        func(r *http.Request) { r.Header.Set("Authorization", "Bearer abcdefghij12") },
		"empty":         func(r *http.Request) { r.SetBasicAuth("", "") },
		"password only": func(r *http.Request) { r.SetBasicAuth("", "abcdefghij12") },
	} {
		for _, req := range [][2]string{{"GET", "/v1/portforward"}, {"PUT", "/v1/vpn/status"}} {
			code, body := do(t, h, req[0], req[1], `{"status":"stopped"}`, edit)
			// qBittorrent's image looks for this prefix.
			if code != 401 || !strings.HasPrefix(body, "Unauthorized") {
				t.Errorf("%s: %s %s = %d %q, want 401 Unauthorized", name, req[0], req[1], code, body)
			}
		}
	}
	if g.calls() != 0 {
		t.Error("an unauthorized request changed the tunnel")
	}
	ok := func(r *http.Request) { r.SetBasicAuth("qbit", "abcdefghij12") }
	if code, body := do(t, h, "GET", "/v1/portforward", "", ok); code != 200 || body != "{\"port\":47317}\n" {
		t.Errorf("with the right credentials: %d %q", code, body)
	}
	// Refusals are logged once a minute at most, without the credentials.
	if n := strings.Count(logs.String(), "refused requests"); n != 1 {
		t.Errorf("%d refusal log lines, want 1:\n%s", n, logs)
	}
	if strings.Contains(logs.String(), "abcdefghij1") {
		t.Error("a password appeared in the log")
	}
}

func TestOnlyLocalHostNames(t *testing.T) {
	h := newServer(&fakeGateway{st: connected()}, nil).ControlAPI()
	for host, code := range map[string]int{
		"127.0.0.1:8000": 200, "localhost:8000": 200, "127.0.0.1": 200,
		"evil.example:8000": 403, "127.0.0.2:8000": 403, "[::1]:8000": 403, "": 403,
	} {
		got, _ := do(t, h, "GET", "/v1/portforward", "", func(r *http.Request) { r.Host = host })
		if got != code {
			t.Errorf("Host %q: %d, want %d", host, got, code)
		}
	}
}

func TestCommands(t *testing.T) {
	logs := &logBuffer{}
	g := &fakeGateway{st: connected()}
	h := newServer(g, logs).Commands()
	// In order: each step starts where the last one left the tunnel.
	for _, c := range []struct {
		path        string
		code        int
		answer      string
		stopped     bool // the wanted state after it
		gatewayCall int  // calls to the gateway so far
	}{
		{"/start", 200, "already running", false, 0},
		{"/reconnect", 200, "reconnecting to another server", false, 1},
		{"/stop", 200, "stopping", true, 2},
		{"/stop", 200, "already stopped", true, 2},
		{"/reconnect", 409, "use 'piavpn start'", true, 2},
		{"/start", 200, "starting", false, 3},
	} {
		code, body := do(t, h, "POST", c.path, "")
		if code != c.code || !strings.Contains(body, c.answer) || g.Running() == c.stopped || g.calls() != c.gatewayCall {
			t.Errorf("POST %s = %d %q (running %v, %d calls); want %d %q (running %v, %d calls)",
				c.path, code, body, g.Running(), g.calls(), c.code, c.answer, !c.stopped, c.gatewayCall)
		}
	}
	if code, _ := do(t, h, "GET", "/stop", ""); code != 405 {
		t.Errorf("GET /stop = %d, want 405", code)
	}
	// Who asked is logged.
	for _, want := range []string{"command: stop", "command: start", "command: reconnect"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no %q in the log", want)
		}
	}
}

func TestRegions(t *testing.T) {
	s := newServer(&fakeGateway{}, nil)
	list := &pia.ServerList{Regions: []pia.Region{
		{ID: "us_chicago", Name: "US Chicago"},
		{ID: "ca_vancouver", Name: "CA Vancouver", PortForward: true},
		{ID: "de-frankfurt", Name: "DE Frankfurt", PortForward: true, Offline: true},
	}}
	s.ServerList = func(context.Context) (*pia.ServerList, error) { return list, nil }
	code, body := do(t, s.Commands(), "GET", "/regions", "")
	var got struct{ Regions []Region }
	if err := json.Unmarshal([]byte(body), &got); code != 200 || err != nil {
		t.Fatalf("%d %q: %v", code, body, err)
	}
	want := []Region{
		{ID: "ca_vancouver", Name: "CA Vancouver", PortForward: true, Configured: true},
		{ID: "de-frankfurt", Name: "DE Frankfurt", PortForward: true, Offline: true},
		{ID: "us_chicago", Name: "US Chicago"},
	}
	if len(got.Regions) != len(want) {
		t.Fatalf("regions %+v", got.Regions)
	}
	for i := range want {
		if got.Regions[i] != want[i] {
			t.Errorf("region %d = %+v, want %+v", i, got.Regions[i], want[i])
		}
	}

	s.ServerList = func(context.Context) (*pia.ServerList, error) { return nil, errors.New("unreachable") }
	if code, body := do(t, s.Commands(), "GET", "/regions", ""); code != 503 || !strings.Contains(body, "unreachable") {
		t.Errorf("list error: %d %q", code, body)
	}
}
