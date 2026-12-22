package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/api"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/portforward"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

// fakeCore exits when told to, and records signals.
type fakeCore struct {
	exit    chan error
	mu      sync.Mutex
	signals []os.Signal
	ignore  bool       // ignore SIGTERM
	sockets []*os.File // what the parent handed it
}

func (c *fakeCore) Wait() error { return <-c.exit }

func (c *fakeCore) Signal(sig os.Signal) error {
	c.mu.Lock()
	c.signals = append(c.signals, sig)
	c.mu.Unlock()
	if sig == syscall.SIGKILL || !c.ignore {
		c.exit <- errors.New("signal: " + sig.String())
	}
	return nil
}

func useFakeCores(t *testing.T) (cores chan *fakeCore, startErr *error) {
	t.Helper()
	oldStart, oldMin, oldStop, oldBind := startCore, coreBackoffMin, coreStopTimeout, bindOwnSockets
	t.Cleanup(func() {
		startCore, coreBackoffMin, coreStopTimeout, bindOwnSockets = oldStart, oldMin, oldStop, oldBind
	})
	coreBackoffMin, coreStopTimeout = time.Millisecond, 50*time.Millisecond
	bindOwnSockets = func() (*ownSockets, error) { return &ownSockets{}, nil }
	cores = make(chan *fakeCore, 10)
	var errStart error
	startCore = func(_ io.Writer, sockets []*os.File) (coreProcess, error) {
		if errStart != nil {
			return nil, errStart
		}
		c := &fakeCore{exit: make(chan error, 2), sockets: sockets}
		cores <- c
		return c, nil
	}
	return cores, &errStart
}

// fakeSockets are three distinct files standing for piavpn's own sockets.
func fakeSockets(t *testing.T) *ownSockets {
	t.Helper()
	open := func(name string) *os.File {
		f, err := os.CreateTemp(t.TempDir(), name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	return &ownSockets{DNSUDP: open("dns-udp"), DNSTCP: open("dns-tcp"), ControlAPI: open("control-api")}
}

// piavpn's own ports are taken before anything else, the network closed
// right after, and every core gets the same sockets, in order.
func TestParentHoldsItsPortsFirstAndHandsThemToEveryCore(t *testing.T) {
	ks := useFakes(t, nil, "")
	cores, _ := useFakeCores(t)
	sockets := fakeSockets(t)
	bindOwnSockets = func() (*ownSockets, error) { ks.record("bind"); return sockets, nil }
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	done := make(chan int)
	go func() { done <- runParent(ctx, logs) }()

	first := <-cores
	first.exit <- errors.New("panic: something broke")
	second := <-cores
	cancel()
	<-done
	if got := ks.events; len(got) < 2 || got[0] != "bind" || got[1] != "close" {
		t.Errorf("events %v, want the ports taken first, then the network closed", got)
	}
	want := []*os.File{sockets.DNSUDP, sockets.DNSTCP, sockets.ControlAPI}
	for i, c := range []*fakeCore{first, second} {
		if len(c.sockets) != len(want) || c.sockets[0] != want[0] || c.sockets[1] != want[1] || c.sockets[2] != want[2] {
			t.Errorf("core %d got sockets %v, want %v", i+1, c.sockets, want)
		}
	}
}

// A port another program took first: no core starts, the network stays
// closed, and the parent tries again until the port is free.
func TestParentWaitsForATakenPort(t *testing.T) {
	ks := useFakes(t, nil, "")
	cores, _ := useFakeCores(t)
	oldDelay := retryDelay
	t.Cleanup(func() { retryDelay = oldDelay })
	retryDelay = time.Millisecond
	tries := 0
	bindOwnSockets = func() (*ownSockets, error) {
		ks.record("bind")
		if tries++; tries < 3 {
			return nil, errors.New("listen tcp4 127.0.0.1:8000: bind: address already in use")
		}
		return fakeSockets(t), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	done := make(chan int)
	go func() { done <- runParent(ctx, logs) }()
	core := <-cores
	cancel()
	core.exit <- nil
	<-done
	if got := ks.events; len(got) < 4 || got[0] != "bind" || got[1] != "close" || got[2] != "bind" || got[3] != "bind" {
		t.Errorf("events %v, want bind, close, then two more binds before a core starts", got)
	}
	if !strings.Contains(logs.String(), "cannot hold piavpn's own ports") || !strings.Contains(logs.String(), "address already in use") {
		t.Errorf("the taken port is not logged:\n%s", logs.String())
	}
}

func TestParentRestartsTheCore(t *testing.T) {
	ks := useFakes(t, nil, "")
	cores, _ := useFakeCores(t)
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	done := make(chan int)
	go func() { done <- runParent(ctx, logs) }()

	first := <-cores
	first.exit <- errors.New("panic: something broke")
	second := <-cores // restarted
	waitFor(t, logs, "the core exited")

	cancel()
	if code := <-done; code != 0 {
		t.Errorf("exit code %d", code)
	}
	if len(second.signals) != 1 || second.signals[0] != syscall.SIGTERM {
		t.Errorf("signals = %v, want SIGTERM", second.signals)
	}
	if events := ks.log(); len(events) == 0 || events[0] != "close" {
		t.Errorf("kill switch events %v; the network must be closed first", events)
	}
	waitFor(t, logs, "the firewall and routing stay in place")
}

// With neither layer of the kill switch in place the namespace is open; the
// parent exits rather than run the core in it (Docker then removes the
// namespace's interface).
func TestParentExitsWhenTheNetworkCannotBeClosed(t *testing.T) {
	ks := useFakes(t, nil, "")
	cores, _ := useFakeCores(t)
	ks.closeErr = fmt.Errorf("%w: routing: operation not permitted; firewall: operation not permitted", errNetworkOpen)
	logs := &syncBuffer{}
	if code := runParent(context.Background(), logs); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if !strings.Contains(logs.String(), "cannot close the network") {
		t.Errorf("log does not say why:\n%s", logs)
	}
	select {
	case <-cores:
		t.Error("the core was started in an open network")
	default:
	}
}

// With the routing alone, the parent tries the firewall a few times, then
// exits. No core runs meanwhile.
func TestParentExitsWithoutAFirewall(t *testing.T) {
	ks := useFakes(t, nil, "")
	cores, _ := useFakeCores(t)
	defer retryDelayForTest(retryDelayForTest(time.Millisecond))
	ks.closeErr = fmt.Errorf("%w: firewall: operation not supported", errNoFirewall)
	logs := &syncBuffer{}
	if code := runParent(context.Background(), logs); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if n := strings.Count(strings.Join(ks.log(), " "), "close"); n != firewallTries {
		t.Errorf("tried %d times, want %d", n, firewallTries)
	}
	if !strings.Contains(logs.String(), "cannot install the firewall: exiting") {
		t.Errorf("log does not say why:\n%s", logs)
	}
	select {
	case <-cores:
		t.Error("the core was started without a firewall")
	default:
	}
}

// While the firewall is in place the parent keeps retrying what is not, for
// as long as it takes.
func TestParentRetriesAPartlyClosedNetwork(t *testing.T) {
	ks := useFakes(t, nil, "")
	cores, _ := useFakeCores(t)
	defer retryDelayForTest(retryDelayForTest(time.Millisecond))
	ks.closeErrs = 2 * firewallTries
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	done := make(chan int)
	go func() { done <- runParent(ctx, logs) }()
	<-cores
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("exit code %d", code)
	}
	if n := strings.Count(logs.String(), "closing the network failed; retrying"); n != 2*firewallTries {
		t.Errorf("%d retries logged, want %d:\n%s", n, 2*firewallTries, logs)
	}
}

func TestParentKillsACoreThatIgnoresSIGTERM(t *testing.T) {
	useFakes(t, nil, "")
	cores, _ := useFakeCores(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() { done <- runParent(ctx, io.Discard) }()
	c := <-cores
	c.mu.Lock()
	c.ignore = true
	c.mu.Unlock()
	cancel()
	<-done
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.signals) != 2 || c.signals[1] != syscall.SIGKILL {
		t.Errorf("signals = %v, want SIGTERM then SIGKILL", c.signals)
	}
}

func TestParentKeepsTryingToStartTheCore(t *testing.T) {
	useFakes(t, nil, "")
	cores, startErr := useFakeCores(t)
	*startErr = errors.New("exec format error")
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	done := make(chan int)
	go func() { done <- runParent(ctx, logs) }()
	waitFor(t, logs, "starting the core failed")
	cancel()
	<-done
	if len(cores) != 0 {
		t.Error("a core started despite the error")
	}
}

// useStatusReaders replaces the readers of wg0 and the firewall that
// "piavpn status" uses.
func useStatusReaders(t *testing.T, wg netcfg.Status, wgErr error, b firewall.Blocked, bErr error) {
	oldWG, oldBlocked, oldRaw, oldRuntime := tunnelStatus, blockedEgress, rawFramesDropped, coreRuntime
	t.Cleanup(func() {
		tunnelStatus, blockedEgress, rawFramesDropped, coreRuntime = oldWG, oldBlocked, oldRaw, oldRuntime
	})
	tunnelStatus = func() (netcfg.Status, error) { return wg, wgErr }
	blockedEgress = func(context.Context) (firewall.Blocked, error) { return b, bErr }
	rawFramesDropped = func(context.Context) (uint64, error) { return 0, nil }
	coreRuntime = func() (api.Runtime, error) { return api.Runtime{}, errors.New("no core") }
}

func TestStatusShowsRuntime(t *testing.T) {
	old := statusFile
	t.Cleanup(func() { statusFile = old })
	statusFile = filepath.Join(t.TempDir(), "status.json")
	if err := writeStatus(statusFile, supervisor.Status{State: supervisor.Connected, Since: time.Now()}); err != nil {
		t.Fatal(err)
	}
	useStatusReaders(t, netcfg.Status{}, errors.New("no wg0"), firewall.Blocked{}, errors.New("no table"))
	var out bytes.Buffer
	run([]string{"status"}, &out, &out)
	if strings.Contains(out.String(), "runtime:") {
		t.Errorf("a runtime line without the core:\n%s", out.String())
	}
	coreRuntime = func() (api.Runtime, error) {
		return api.Runtime{Goroutines: 34, HeapBytes: 6_500_000, OpenFiles: 18}, nil
	}
	out.Reset()
	run([]string{"status"}, &out, &out)
	if want := "runtime:    34 goroutines, 6.2 MiB heap, 18 open files"; !strings.Contains(out.String(), want) {
		t.Errorf("missing %q in:\n%s", want, out.String())
	}
}

func TestStatusCommand(t *testing.T) {
	old := statusFile
	t.Cleanup(func() { statusFile = old })
	statusFile = filepath.Join(t.TempDir(), "status.json")
	// Outside the gateway's namespace: neither wg0 nor the firewall.
	useStatusReaders(t, netcfg.Status{}, errors.New("no wg0"), firewall.Blocked{}, errors.New("no table"))

	var out bytes.Buffer
	if code := run([]string{"status"}, &out, &out); code != 1 || !strings.Contains(out.String(), "no status yet") {
		t.Errorf("without a status file: exit %d, %q", code, out.String())
	}
	st := supervisor.Status{State: supervisor.Connected, Since: time.Now().Add(-time.Minute), Region: "uk", Server: "london401",
		Endpoint: netip.MustParseAddrPort("203.0.113.10:1337"), PeerIP: netip.MustParseAddr("10.13.1.2")}
	if err := writeStatus(statusFile, st); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"status"}, &out, &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	for _, want := range []string{"state:      CONNECTED", "region:     uk", "endpoint:   203.0.113.10:1337", "tunnel ip:  10.13.1.2", "(1m0s ago)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "last error") || strings.Contains(out.String(), "invalid") || strings.Contains(out.String(), "port") ||
		strings.Contains(out.String(), "handshake") || strings.Contains(out.String(), "blocked") {
		t.Errorf("empty fields printed:\n%s", out.String())
	}

	st.PortForwarding = true
	st.Port = &portforward.Status{Port: 40001, BoundAt: time.Now().Add(-2 * time.Minute), Expires: time.Date(2027, 2, 7, 12, 0, 0, 0, time.UTC), LastError: "bindPort: timeout"}
	if err := writeStatus(statusFile, st); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	run([]string{"status"}, &out, &out)
	for _, want := range []string{"port:       40001 (bound 2m0s ago, expires 2027-02-0", "port error: bindPort: timeout"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}

func TestEarlyLoggerFollowsLogFormat(t *testing.T) {
	var out bytes.Buffer
	t.Setenv("LOG_FORMAT", "json")
	earlyLogger(&out).Info("hello")
	if !strings.HasPrefix(out.String(), "{") {
		t.Errorf("LOG_FORMAT=json gave %q", out.String())
	}
	out.Reset()
	t.Setenv("LOG_FORMAT", "text")
	earlyLogger(&out).Info("hello")
	if !strings.Contains(out.String(), "msg=hello") {
		t.Errorf("LOG_FORMAT=text gave %q", out.String())
	}
}

func TestStatusShowsHandshakeAndBlocked(t *testing.T) {
	old := statusFile
	t.Cleanup(func() { statusFile = old })
	statusFile = filepath.Join(t.TempDir(), "status.json")
	if err := writeStatus(statusFile, supervisor.Status{State: supervisor.Connected, Since: time.Now()}); err != nil {
		t.Fatal(err)
	}
	var to []firewall.Destination
	for i := range 7 {
		to = append(to, firewall.Destination{Addr: netip.MustParseAddr("192.168.1.1"), Proto: "udp", Port: uint16(1900 + i), Packets: uint64(9 - i)})
	}
	useStatusReaders(t, netcfg.Status{HasPeer: true, LastHandshake: time.Now().Add(-40 * time.Second)}, nil,
		firewall.Blocked{Packets: 42, To: to}, nil)
	var out bytes.Buffer
	if code := run([]string{"status"}, &out, &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	for _, want := range []string{"handshake:  40s ago", "blocked:    42 outgoing packets dropped", "192.168.1.1 udp/1900: 9", "and 2 more destinations"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "udp/1905") {
		t.Errorf("more than %d destinations listed:\n%s", statusDestinations, out.String())
	}
	if strings.Contains(out.String(), "frames") {
		t.Errorf("frames listed though none were dropped:\n%s", out.String())
	}

	rawFramesDropped = func(context.Context) (uint64, error) { return 3, nil }
	out.Reset()
	run([]string{"status"}, &out, &out)
	if !strings.Contains(out.String(), "3 frames written directly to eth0 dropped: a container in the vpn network has NET_RAW") {
		t.Errorf("dropped frames not shown:\n%s", out.String())
	}

	useStatusReaders(t, netcfg.Status{HasPeer: true}, nil, firewall.Blocked{}, nil)
	out.Reset()
	run([]string{"status"}, &out, &out)
	if !strings.Contains(out.String(), "handshake:  never") || !strings.Contains(out.String(), "blocked:    0 outgoing") {
		t.Errorf("no handshake yet, nothing blocked:\n%s", out.String())
	}
}
