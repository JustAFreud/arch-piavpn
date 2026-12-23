//go:build integration

// Integration tests for piavpn's own sockets (ports.go): run as root in a
// throwaway privileged container with no network (test/integration/run.sh),
// so they bind the real ports and set the real mark.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/JustAFreud/arch-piavpn/internal/firewall"
)

// coreEnv makes the test binary act as a core that inherits the sockets.
const coreEnv = "PIAVPN_TEST_INHERIT"

func TestMain(m *testing.M) {
	if os.Getenv(coreEnv) == "1" {
		os.Exit(inheritAsACore())
	}
	os.Exit(m.Run())
}

// inheritAsACore does what a core does with the sockets: checks them, then
// opens them for the forwarder and the control API.
func inheritAsACore() int {
	s, err := inheritedSockets()
	if err != nil {
		fmt.Println("refused:", err)
		return 1
	}
	pc, l, err := s.dnsListener()()
	if err != nil {
		fmt.Println("DNS:", err)
		return 1
	}
	_ = pc.Close()
	_ = l.Close()
	api, err := s.controlAPIListener()
	if err != nil {
		fmt.Println("control API:", err)
		return 1
	}
	_ = api.Close()
	fmt.Println("inherited")
	return 0
}

// runCoreWith runs this binary as a core with files as its fds 3, 4, 5.
func runCoreWith(t *testing.T, files []*os.File) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), os.Args[0]) //nolint:gosec // this test binary
	cmd.Env = append(os.Environ(), coreEnv+"=1")
	cmd.ExtraFiles = files
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// bindAgain tries to bind addr once more, the way another program might.
func bindAgain(network, addr string, reusePort bool) error {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		_ = c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			if reusePort {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, 15 /* SO_REUSEPORT */, 1)
			}
		})
		return serr
	}}
	if network == "udp4" {
		pc, err := lc.ListenPacket(context.Background(), network, addr)
		if err == nil {
			_ = pc.Close()
		}
		return err
	}
	l, err := lc.Listen(context.Background(), network, addr)
	if err == nil {
		_ = l.Close()
	}
	return err
}

// checkNoSecondBind: while the parent holds piavpn's ports, nothing else can
// bind them, whatever address and options it asks for.
func checkNoSecondBind(t *testing.T) {
	t.Helper()
	dns, api := strconv.Itoa(firewall.DNSPort), strconv.Itoa(firewall.ControlAPIPort)
	for _, c := range []struct{ network, port string }{{"udp4", dns}, {"tcp4", dns}, {"tcp4", api}} {
		for _, addr := range []string{"127.0.0.1", "0.0.0.0"} {
			for _, reusePort := range []bool{false, true} {
				if err := bindAgain(c.network, addr+":"+c.port, reusePort); !errors.Is(err, syscall.EADDRINUSE) {
					t.Errorf("%s %s:%s (SO_REUSEPORT %t): a second bind got %v, want EADDRINUSE", c.network, addr, c.port, reusePort, err)
				}
			}
		}
	}
}

func TestLiveOwnSockets(t *testing.T) {
	if out, err := exec.CommandContext(context.Background(), "ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("ip link set lo up: %v: %s", err, out)
	}
	s, err := bindOwnSockets()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for name, f := range map[string]*os.File{"DNS (UDP)": s.DNSUDP, "DNS (TCP)": s.DNSTCP, "control API": s.ControlAPI} {
		mark, err := syscall.GetsockoptInt(int(f.Fd()), syscall.SOL_SOCKET, syscall.SO_MARK)
		if err != nil || mark != firewall.MarkListener {
			t.Errorf("%s: mark %#x (%v), want %#x", name, mark, err, firewall.MarkListener)
		}
	}

	checkNoSecondBind(t)

	// A core inherits them, in order; in another order it refuses them.
	if out, err := runCoreWith(t, s.files()); err != nil || !strings.Contains(out, "inherited") {
		t.Errorf("a core did not inherit the sockets: %v\n%s", err, out)
	}
	if out, err := runCoreWith(t, []*os.File{s.DNSTCP, s.DNSUDP, s.ControlAPI}); err == nil || !strings.Contains(out, "refused") {
		t.Errorf("a core accepted the sockets in the wrong order: %v\n%s", err, out)
	}
	if out, err := runCoreWith(t, nil); err == nil || !strings.Contains(out, "refused") {
		t.Errorf("a core ran without the sockets: %v\n%s", err, out)
	}
}

// Sockets from markedDialer carry the mark the firewall keys on.
func TestLiveMarkedDialer(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	conn, err := markedDialer(firewall.MarkBootstrap)(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var mark int
	var gerr error
	if err := raw.Control(func(fd uintptr) { mark, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK) }); err != nil {
		t.Fatal(err)
	}
	if gerr != nil || mark != firewall.MarkBootstrap {
		t.Errorf("mark = %#x (%v), want %#x", mark, gerr, firewall.MarkBootstrap)
	}
}
