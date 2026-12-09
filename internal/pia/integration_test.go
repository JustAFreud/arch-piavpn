//go:build integration

package pia

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/JustAFreud/arch-piavpn/internal/firewall"
)

// Sockets from MarkedDialer carry the mark the firewall keys on. Needs
// NET_ADMIN (run by test/integration/run.sh).
func TestLiveMarkedDialer(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	conn, err := MarkedDialer(firewall.MarkBootstrap)(context.Background(), "tcp", ln.Addr().String())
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
