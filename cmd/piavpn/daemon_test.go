package main

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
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

func useFakes(t *testing.T, env map[string]string, capEff string) {
	t.Helper()
	oldC, oldS := configSource, liveSystem
	t.Cleanup(func() { configSource, liveSystem = oldC, oldS })
	configSource, liveSystem = fakeConfig(env), fakeSystem(capEff)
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
	useFakes(t, map[string]string{"PIA_REGIONS": "uk", "LOG_FORMAT": "json"}, "0000000000001000")
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	done := make(chan int)
	go func() { done <- runDaemon(ctx, logs, time.Hour) }()

	waitFor(t, logs, `"msg":"setup checks passed"`)
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	waitFor(t, logs, "piavpn stopping")
}

// A broken setup must not end the process: it logs, waits and checks again.
func TestDaemonBadSetupStaysUpAndRechecks(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	useFakes(t, nil, "0000000000001000")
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
}

func TestHealth(t *testing.T) {
	tests := []struct {
		name     string
		env      map[string]string
		capEff   string
		wantCode int
	}{
		{"healthy", map[string]string{"PIA_REGIONS": "uk"}, "0000000000001000", 0},
		{"bad config", nil, "0000000000001000", 1},
		{"no NET_ADMIN", map[string]string{"PIA_REGIONS": "uk"}, "0000000000000000", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useFakes(t, tt.env, tt.capEff)
			var out bytes.Buffer
			if code := run([]string{"health"}, &out, &out); code != tt.wantCode {
				t.Errorf("exit code %d, want %d: %s", code, tt.wantCode, out.String())
			}
		})
	}
}
