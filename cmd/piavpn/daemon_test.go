package main

import (
	"bytes"
	"context"
	"errors"
	stdlog "log"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

// syncBuffer lets the test read logs while the daemon goroutine writes them.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// fakeKillSwitch records what the daemon asks of the network, in order.
type fakeKillSwitch struct {
	mu        sync.Mutex
	events    []string
	closeErrs int   // fail Close this many times first
	closeErr  error // then, if set, fail every Close with it
	problems  []string
	opened    firewall.Spec
}

func (f *fakeKillSwitch) record(e string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
}

func (f *fakeKillSwitch) Close(context.Context, *slog.Logger) error {
	f.record("close")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closeErrs > 0 {
		f.closeErrs--
		return errors.New("nft: not ready")
	}
	return f.closeErr
}

func (f *fakeKillSwitch) Apply(_ context.Context, spec firewall.Spec) error {
	f.record("open")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened = spec
	return nil
}

func (f *fakeKillSwitch) Watch(context.Context, *slog.Logger) { f.record("watch") }

func (f *fakeKillSwitch) Problems(context.Context, firewall.Spec) []string { return f.problems }

// log returns the recorded events, leaving out "watch": the watchdog runs in
// its own goroutine, so its position in the list is not deterministic.
func (f *fakeKillSwitch) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, e := range f.events {
		if e != "watch" {
			out = append(out, e)
		}
	}
	return out
}

// fakeTunnel records that the tunnel was started, then waits for shutdown.
type fakeTunnel struct{ ks *fakeKillSwitch }

func (f fakeTunnel) Run(ctx context.Context) { f.ks.record("tunnel"); <-ctx.Done() }

// useFakes replaces the configuration, the container checks and the kill
// switch. Reading the configuration is recorded as "config" in ks's events.
func useFakes(t *testing.T, env map[string]string, capEff string) *fakeKillSwitch {
	t.Helper()
	oldC, oldS, oldK, oldT, oldF, oldI := configSource, liveSystem, newKillSwitch, newTunnelRunner, statusFile, inheritedSockets
	t.Cleanup(func() {
		configSource, liveSystem, newKillSwitch, newTunnelRunner, statusFile, inheritedSockets = oldC, oldS, oldK, oldT, oldF, oldI
	})
	inheritedSockets = func() (*ownSockets, error) { return &ownSockets{}, nil }
	oldAPI := controlAPIProblem
	t.Cleanup(func() { controlAPIProblem = oldAPI })
	controlAPIProblem = func(context.Context, *config.Config) string { return "" }
	ks := &fakeKillSwitch{}
	configSource = func() config.Source { ks.record("config"); return fakeConfig(env)() }
	liveSystem = fakeSystem(capEff)
	newKillSwitch = func() killSwitch { return ks }
	statusFile = filepath.Join(t.TempDir(), "status.json")
	newTunnelRunner = func(*config.Config, firewall.Spec, supervisor.Firewall, *ownSockets, *slog.Logger) (tunnelRunner, error) {
		return fakeTunnel{ks}, nil
	}
	return ks
}

// waitFor polls the log until it contains want; the daemon runs concurrently.
func waitFor(t *testing.T, logs *syncBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("log never contained %q:\n%s", want, logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDaemonGoodSetupWaitsForShutdown(t *testing.T) {
	ks := useFakes(t, map[string]string{"PIA_REGIONS": "uk", "LOG_FORMAT": "json", "INBOUND_PORTS": "6881"}, "0000000000001000")
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	done := make(chan int)
	go func() { done <- runCore(ctx, logs, time.Hour) }()

	waitFor(t, logs, `"msg":"inbound ports open"`)
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	waitFor(t, logs, "the firewall and routing stay in place")

	// The network must be closed before the configuration is even read, and
	// the tunnel started only once the inbound ports are set.
	events := strings.Join(ks.log(), ",")
	if !strings.HasPrefix(events, "close,") || !strings.Contains(events, "config") || !strings.HasSuffix(events, "open,tunnel") {
		t.Errorf("events = %s; want close first, then config, then open and the tunnel", events)
	}
	if got := ks.opened.InboundPorts; len(got) != 2 || got[0] != 8080 || got[1] != 6881 {
		t.Errorf("opened inbound ports %v, want [8080 6881]", got)
	}
}

// setRetryDelay changes retryDelay until the test ends.
func setRetryDelay(t *testing.T, d time.Duration) {
	old := retryDelay
	retryDelay = d
	t.Cleanup(func() { retryDelay = old })
}

// If the firewall cannot be installed, nothing else happens: no config, no
// open ports. The daemon keeps retrying.
func TestDaemonRetriesClosingTheNetwork(t *testing.T) {
	ks := useFakes(t, map[string]string{"PIA_REGIONS": "uk"}, "0000000000001000")
	ks.closeErrs = 1
	setRetryDelay(t, 10*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	done := make(chan int)
	go func() { done <- runCore(ctx, logs, time.Hour) }()
	waitFor(t, logs, "inbound ports open")
	cancel()
	<-done
	events := strings.Join(ks.log(), ",")
	if !strings.HasPrefix(events, "close,close,") {
		t.Errorf("events = %s; want a failed close, a retry, and only then the rest", events)
	}
	waitFor(t, logs, "closing the network failed; retrying")
}

// A broken setup must not end the process: it logs, waits and checks again.
func TestDaemonBadSetupStaysUpAndRechecks(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	ks := useFakes(t, nil, "0000000000001000")
	configSource = func() config.Source {
		mu.Lock()
		defer mu.Unlock()
		calls++
		return fakeConfig(nil)()
	}
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	done := make(chan int)
	go func() { done <- runCore(ctx, logs, 5*time.Millisecond) }()

	waitFor(t, logs, "PIA_REGIONS: required")
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := calls
		mu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("setup checked %d times, want at least 3", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	for _, e := range ks.log() {
		if e == "open" || e == "tunnel" {
			t.Errorf("%s happened with a broken setup", e)
		}
	}
	if st, err := readStatus(statusFile); err != nil || st.State != supervisor.ConfigError {
		t.Errorf("status = %+v, %v; want CONFIG_ERROR", st, err)
	}
}

// A core started without the sockets "piavpn run" hands it (ports.go)
// never binds piavpn's ports itself, and starts nothing.
func TestCoreRefusesToRunWithoutItsSockets(t *testing.T) {
	ks := useFakes(t, map[string]string{"PIA_REGIONS": "uk"}, "0000000000001000")
	inheritedSockets = func() (*ownSockets, error) { return nil, errors.New("a socket is missing") }
	logs := &syncBuffer{}
	if code := runCore(context.Background(), logs, time.Hour); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if len(ks.events) != 0 {
		t.Errorf("the core went on without its sockets: %v", ks.events)
	}
	if !strings.Contains(logs.String(), "a socket is missing") {
		t.Errorf("the reason is not logged:\n%s", logs.String())
	}
}

// Go's HTTP client writes "Unsolicited response received ..." to the standard
// log, with the text a DNS upstream sent on an idle connection.
func TestCoreSilencesTheStandardLog(t *testing.T) {
	useFakes(t, nil, "")
	var out bytes.Buffer
	old := stdlog.Writer()
	stdlog.SetOutput(&out)
	defer stdlog.SetOutput(old)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runCore(ctx, &syncBuffer{}, time.Hour)
	stdlog.Print("private-tracker-name.test")
	if out.Len() != 0 {
		t.Errorf("the standard log reached the container's log: %s", out.String())
	}
}
