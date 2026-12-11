package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/portforward"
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

func (f *fakeKillSwitch) Apply(_ context.Context, spec firewall.Spec) error {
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

// fakeTunnel records that the tunnel was started, then waits for shutdown.
type fakeTunnel struct{ ks *fakeKillSwitch }

func (f fakeTunnel) Run(ctx context.Context) { f.ks.record("tunnel"); <-ctx.Done() }

// useFakes replaces the configuration, the container checks and the kill
// switch. Reading the configuration is recorded as "config" in ks's events.
func useFakes(t *testing.T, env map[string]string, capEff string) *fakeKillSwitch {
	t.Helper()
	oldC, oldS, oldK, oldT, oldF := configSource, liveSystem, newKillSwitch, newTunnelRunner, statusFile
	t.Cleanup(func() {
		configSource, liveSystem, newKillSwitch, newTunnelRunner, statusFile = oldC, oldS, oldK, oldT, oldF
	})
	ks := &fakeKillSwitch{}
	configSource = func() config.Source { ks.record("config"); return fakeConfig(env)() }
	liveSystem = fakeSystem(capEff)
	newKillSwitch = func() killSwitch { return ks }
	statusFile = filepath.Join(t.TempDir(), "status.json")
	newTunnelRunner = func(*config.Config, firewall.Spec, supervisor.Firewall, *slog.Logger) (tunnelRunner, error) {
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

// If the firewall cannot be installed, nothing else happens: no config, no
// open ports. The daemon keeps retrying.
func TestDaemonRetriesClosingTheNetwork(t *testing.T) {
	ks := useFakes(t, map[string]string{"PIA_REGIONS": "uk"}, "0000000000001000")
	ks.closeErrs = 1
	defer func(d time.Duration) { retryDelayForTest(d) }(retryDelayForTest(10 * time.Millisecond))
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

func TestHealth(t *testing.T) {
	good := map[string]string{"PIA_REGIONS": "uk"}
	connected := &supervisor.Status{State: supervisor.Connected}
	fresh := netcfg.Status{HasPeer: true, LastHandshake: time.Now().Add(-time.Minute)}
	withPort := func(p *portforward.Status) *supervisor.Status {
		return &supervisor.Status{State: supervisor.Connected, PortForwarding: true, Port: p}
	}
	tests := []struct {
		name     string
		env      map[string]string
		capEff   string
		problems []string
		status   *supervisor.Status // nil: no status file
		wg       netcfg.Status
		wgErr    error
		want     string // "" means healthy
	}{
		{"healthy", good, "0000000000001000", nil, connected, fresh, nil, ""},
		{"bad config", nil, "0000000000001000", nil, connected, fresh, nil, "setup checks fail"},
		{"no NET_ADMIN", good, "0000000000000000", nil, connected, fresh, nil, "setup checks fail"},
		{"firewall broken", good, "0000000000001000", []string{"chain output must be ..."}, connected, fresh, nil, "chain output"},
		{"starting", good, "0000000000001000", nil, nil, fresh, nil, "no status yet"},
		{"connecting", good, "0000000000001000", nil, &supervisor.Status{State: supervisor.Connecting, LastError: "addKey: 503"}, fresh, nil, "CONNECTING: addKey: 503"},
		{"core died, wg0 gone", good, "0000000000001000", nil, connected, netcfg.Status{}, errors.New("reading wg0: file does not exist"), "reading wg0"},
		{"no peer", good, "0000000000001000", nil, connected, netcfg.Status{}, nil, "wg0 has no peer"},
		{"stale handshake", good, "0000000000001000", nil, connected, netcfg.Status{HasPeer: true, LastHandshake: time.Now().Add(-10 * time.Minute)}, nil, "no WireGuard handshake"},
		{"port bound", good, "0000000000001000", nil, withPort(&portforward.Status{Port: 40001, BoundAt: time.Now().Add(-14 * time.Minute)}), fresh, nil, ""},
		{"no port yet", good, "0000000000001000", nil, withPort(nil), fresh, nil, "no forwarded port yet"},
		{"port refused", good, "0000000000001000", nil, withPort(&portforward.Status{LastError: "getSignature: HTTP 503"}), fresh, nil, "no forwarded port yet: getSignature: HTTP 503"},
		{"port not rebound", good, "0000000000001000", nil, withPort(&portforward.Status{Port: 40001, BoundAt: time.Now().Add(-25 * time.Minute), LastError: "bindPort: timeout"}), fresh, nil, "port 40001 was last bound at"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks := useFakes(t, tt.env, tt.capEff)
			ks.problems = tt.problems
			if tt.status != nil {
				if err := writeStatus(statusFile, *tt.status); err != nil {
					t.Fatal(err)
				}
			}
			old := tunnelStatus
			t.Cleanup(func() { tunnelStatus = old })
			tunnelStatus = func() (netcfg.Status, error) { return tt.wg, tt.wgErr }
			useDNS(t, "")

			var out bytes.Buffer
			code := run([]string{"health"}, &out, &out)
			if tt.want == "" && code != 0 {
				t.Errorf("unhealthy: %s", out.String())
			}
			if tt.want != "" && (code != 1 || !strings.Contains(out.String(), tt.want)) {
				t.Errorf("exit %d, %q; want 1 and %q", code, out.String(), tt.want)
			}
		})
	}
}

// useDNS makes the DNS canary report problem ("" for none).
func useDNS(t *testing.T, problem string) {
	t.Helper()
	old := dnsProblem
	t.Cleanup(func() { dnsProblem = old })
	dnsProblem = func(context.Context) string { return problem }
}

func TestHealthNeedsDNS(t *testing.T) {
	fresh := netcfg.Status{HasPeer: true, LastHandshake: time.Now().Add(-time.Minute)}
	for _, c := range []struct {
		name   string
		status supervisor.Status
		want   string
	}{
		{"DNS fails", supervisor.Status{State: supervisor.Connected}, "DNS: DNS answers SERVFAIL"},
		// The port problem is the more useful one to show.
		{"port and DNS fail", supervisor.Status{State: supervisor.Connected, PortForwarding: true}, "no forwarded port yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			useFakes(t, map[string]string{"PIA_REGIONS": "uk"}, "0000000000001000")
			if err := writeStatus(statusFile, c.status); err != nil {
				t.Fatal(err)
			}
			old := tunnelStatus
			t.Cleanup(func() { tunnelStatus = old })
			tunnelStatus = func() (netcfg.Status, error) { return fresh, nil }
			useDNS(t, "DNS: DNS answers SERVFAIL: the DNS upstream cannot be reached through the tunnel")
			var out bytes.Buffer
			if code := run([]string{"health"}, &out, &out); code != 1 || !strings.Contains(out.String(), c.want) {
				t.Errorf("exit %d, %q; want 1 and %q", code, out.String(), c.want)
			}
		})
	}
}
