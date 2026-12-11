package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/JustAFreud/arch-piavpn/internal/api"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

type cliGateway struct {
	mu      sync.Mutex
	stopped bool
	asked   []string
}

func (g *cliGateway) Status() supervisor.Status {
	return supervisor.Status{State: supervisor.Connected}
}
func (g *cliGateway) Running() bool { g.mu.Lock(); defer g.mu.Unlock(); return !g.stopped }
func (g *cliGateway) Stop()         { g.do("stop", true) }
func (g *cliGateway) Start()        { g.do("start", false) }
func (g *cliGateway) Reconnect()    { g.do("reconnect", g.stopped) }

func (g *cliGateway) do(what string, stopped bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asked, g.stopped = append(g.asked, what), stopped
}

// serveCommands serves the real command socket, in front of g, at a
// temporary socketPath until the test ends.
func serveCommands(t *testing.T, g *cliGateway, list *pia.ServerList) {
	t.Helper()
	old := socketPath
	socketPath = filepath.Join(t.TempDir(), "ctl.sock")
	t.Cleanup(func() { socketPath = old })
	srv := &api.Server{
		Gateway:    g,
		ServerList: func(context.Context) (*pia.ServerList, error) { return list, nil },
		Configured: []string{"ca_vancouver"},
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	l, err := api.ListenSocket(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		api.Serve(ctx, "command socket", func() (net.Listener, error) { return l, nil }, srv.Commands(), api.CommandLimits, srv.Log)
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
}

func TestControlCommands(t *testing.T) {
	g := &cliGateway{}
	serveCommands(t, g, nil)
	for _, c := range []struct {
		args        []string
		code        int
		out, errOut string
	}{
		{[]string{"reconnect"}, 0, "reconnecting to another server", ""},
		{[]string{"stop"}, 0, "stopping", ""},
		{[]string{"reconnect"}, 1, "", "the tunnel is stopped; use 'piavpn start'"},
		{[]string{"stop"}, 0, "already stopped", ""},
		{[]string{"start"}, 0, "starting", ""},
		{[]string{"start"}, 0, "already running", ""},
	} {
		var stdout, stderr bytes.Buffer
		code := run(c.args, &stdout, &stderr)
		if code != c.code || !strings.Contains(stdout.String(), c.out) || !strings.Contains(stderr.String(), c.errOut) {
			t.Errorf("piavpn %s = %d, %q, %q; want %d, %q, %q", c.args[0], code, stdout.String(), stderr.String(), c.code, c.out, c.errOut)
		}
	}
	if got := strings.Join(g.asked, ","); got != "reconnect,stop,start" {
		t.Errorf("the tunnel was asked to %s", got)
	}
}

func TestRegionsCommand(t *testing.T) {
	serveCommands(t, &cliGateway{}, &pia.ServerList{Regions: []pia.Region{
		{ID: "us_chicago", Name: "US Chicago"},
		{ID: "ca_vancouver", Name: "CA Vancouver", PortForward: true},
		{ID: "de-frankfurt", Name: "DE\x1b[2JFrankfurt", PortForward: true, Offline: true},
	}})
	var stdout, stderr bytes.Buffer
	if code := run([]string{"regions"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "REGION") {
		t.Fatalf("output:\n%s", stdout.String())
	}
	for i, want := range [][]string{
		{"ca_vancouver", "CA Vancouver", "yes", "in PIA_REGIONS"},
		{"de-frankfurt", "DE[2JFrankfurt", "yes", "offline"}, // the escape character is dropped
		{"us_chicago", "US Chicago", "no"},
	} {
		for _, w := range want {
			if !strings.Contains(lines[i+1], w) {
				t.Errorf("line %q lacks %q", lines[i+1], w)
			}
		}
	}
	if strings.ContainsRune(stdout.String(), '\x1b') {
		t.Error("a control character reached the terminal")
	}
}

func TestControlWithoutTheCore(t *testing.T) {
	old := socketPath
	socketPath = filepath.Join(t.TempDir(), "missing.sock")
	t.Cleanup(func() { socketPath = old })
	var stdout, stderr bytes.Buffer
	if code := run([]string{"stop"}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "docker compose exec vpn") {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
}

// The real reader, over the real socket: this process's own numbers.
func TestCoreRuntimeOverTheSocket(t *testing.T) {
	serveCommands(t, &cliGateway{}, nil)
	r, err := coreRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if r.Goroutines < 2 || r.HeapBytes == 0 || r.OpenFiles < 3 {
		t.Errorf("implausible runtime %+v", r)
	}
}
