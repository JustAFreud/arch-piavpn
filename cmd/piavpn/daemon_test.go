package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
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
	closeErrs int // fail Close this many times first
	problems  []string
	opened    firewall.Spec
}

func (f *fakeKillSwitch) record(e string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
}

func (f *fakeKillSwitch) Close(context.Context) error {
	f.record("close")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closeErrs > 0 {
		f.closeErrs--
		return errors.New("nft: not ready")
	}
	return nil
}

func (f *fakeKillSwitch) Open(_ context.Context, spec firewall.Spec) error {
	f.record("open")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened = spec
	return nil
}

func (f *fakeKillSwitch) Watch(context.Context, *slog.Logger) { f.record("watch") }

func (f *fakeKillSwitch) Problems(context.Context) []string { return f.problems }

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

// useFakes replaces the configuration, the container checks and the kill
// switch. Reading the configuration is recorded as "config" in ks's events.
func useFakes(t *testing.T, env map[string]string, capEff string) *fakeKillSwitch {
	t.Helper()
	oldC, oldS, oldK := configSource, liveSystem, newKillSwitch
	t.Cleanup(func() { configSource, liveSystem, newKillSwitch = oldC, oldS, oldK })
	ks := &fakeKillSwitch{}
	configSource = func() config.Source { ks.record("config"); return fakeConfig(env)() }
	liveSystem = fakeSystem(capEff)
	newKillSwitch = func() killSwitch { return ks }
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
	go func() { done <- runDaemon(ctx, logs, time.Hour) }()

	waitFor(t, logs, `"msg":"inbound ports open"`)
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	waitFor(t, logs, "the firewall and routing stay in place")

	// The network must be closed before the configuration is even read.
	events := strings.Join(ks.log(), ",")
	if !strings.HasPrefix(events, "close,") || !strings.Contains(events, "config") || !strings.HasSuffix(events, "open") {
		t.Errorf("events = %s; want close first, then config, and open last", events)
	}
	if got := ks.opened.InboundPorts; len(got) != 2 || got[0] != 8080 || got[1] != 6881 {
		t.Errorf("opened inbound ports %v, want [8080 6881]", got)
	}
}

// If the firewall cannot be installed, nothing else happens: no config, no
// open ports. The daemon keeps retrying.
func TestDaemonRetriesClosingTheNetwork(t *testing.T) {
	ks := useFakes(t, map[string]string{"PIA_REGIONS": "uk"}, "0000000000001000")
	ks.closeErrs = 1
	defer func(d time.Duration) { retryDelayForTest(d) }(retryDelayForTest(10 * time.Millisecond))
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	done := make(chan int)
	go func() { done <- runDaemon(ctx, logs, time.Hour) }()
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
	go func() { done <- runDaemon(ctx, logs, 5*time.Millisecond) }()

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
		if e == "open" {
			t.Error("inbound ports were opened with a broken setup")
		}
	}
}

func TestHealth(t *testing.T) {
	tests := []struct {
		name     string
		env      map[string]string
		capEff   string
		problems []string
		wantCode int
	}{
		{"healthy", map[string]string{"PIA_REGIONS": "uk"}, "0000000000001000", nil, 0},
		{"bad config", nil, "0000000000001000", nil, 1},
		{"no NET_ADMIN", map[string]string{"PIA_REGIONS": "uk"}, "0000000000000000", nil, 1},
		{"firewall broken", map[string]string{"PIA_REGIONS": "uk"}, "0000000000001000", []string{"chain output must be ..."}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks := useFakes(t, tt.env, tt.capEff)
			ks.problems = tt.problems
			var out bytes.Buffer
			if code := run([]string{"health"}, &out, &out); code != tt.wantCode {
				t.Errorf("exit code %d, want %d: %s", code, tt.wantCode, out.String())
			}
		})
	}
}
