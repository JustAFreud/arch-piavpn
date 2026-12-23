package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/dns"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
)

// piavpn's own ports on 127.0.0.1: the DNS forwarder (UDP and TCP 53) and
// the control API (TCP 8000). Any program in the namespace may bind a port
// that is free, so whoever binds these first answers the namespace's DNS
// and receives the control API's password.
//
// So "piavpn run" binds them before anything else, marks them for the
// firewall (firewall.MarkListener), and holds them for the container's
// life; every core it starts inherits them (exec.Cmd.ExtraFiles). The ports
// are never free, not even while the core restarts. And the firewall gives
// loopback traffic for them only to sockets with that mark, which only
// piavpn can set (NET_ADMIN or NET_RAW), so a program that got a port first
// would receive nothing.
//
// The core never binds them itself: without the inherited sockets it does
// not start (inheritedSockets).

// dnsAddr is where the namespace's resolver listens: the vpn service sets
// dns: 127.0.0.1, and the firewall redirects other port-53 traffic here.
var dnsAddr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), firewall.DNSPort)

// controlAPIAddr is the control API's: loopback only, for processes in this
// network namespace (qBittorrent), never for the LAN or the tunnel.
var controlAPIAddr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), config.ControlAPIPort)

// ownSockets are the sockets, in the order a core inherits them.
type ownSockets struct {
	DNSUDP, DNSTCP, ControlAPI *os.File
}

// files lists the sockets in their inherited order (ExtraFiles).
func (s *ownSockets) files() []*os.File { return []*os.File{s.DNSUDP, s.DNSTCP, s.ControlAPI} }

// Close closes the sockets (a core's copies, or the parent's in tests).
func (s *ownSockets) Close() {
	for _, f := range s.files() {
		if f != nil {
			_ = f.Close()
		}
	}
}

// firstInheritedFD is where ExtraFiles begin: after stdin, stdout, stderr.
const firstInheritedFD = 3

// bindOwnSockets binds and marks the three sockets ("piavpn run"). It
// fails if a port is taken, or the mark cannot be set. Tests replace it.
var bindOwnSockets = func() (*ownSockets, error) {
	lc := net.ListenConfig{Control: markSocket(firewall.MarkListener)}
	ctx := context.Background()
	var s ownSockets
	pc, err := lc.ListenPacket(ctx, "udp4", dnsAddr.String())
	if err != nil {
		return nil, err
	}
	if s.DNSUDP, err = fileOf(pc.(*net.UDPConn)); err != nil {
		return nil, err
	}
	for _, l := range []struct {
		addr netip.AddrPort
		f    **os.File
	}{{dnsAddr, &s.DNSTCP}, {controlAPIAddr, &s.ControlAPI}} {
		// Go's listeners set SO_REUSEADDR, which on Linux still refuses a
		// second listener on the port (and never sets SO_REUSEPORT, which
		// would let others join).
		ln, err := lc.Listen(ctx, "tcp4", l.addr.String())
		if err != nil {
			s.Close()
			return nil, err
		}
		if *l.f, err = fileOf(ln.(*net.TCPListener)); err != nil {
			s.Close()
			return nil, err
		}
	}
	return &s, nil
}

// markSocket sets a firewall mark on a socket before it is bound or connected.
// Setting a mark needs NET_ADMIN; only piavpn has it, which is what makes marks
// a safe key for firewall exceptions.
func markSocket(mark int) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
		}); err != nil {
			return err
		}
		if serr != nil {
			return fmt.Errorf("marking the socket for the firewall: %w", serr)
		}
		return nil
	}
}

// fileOf keeps a socket as a file (a duplicate) and closes the original:
// the parent only holds the sockets, it never serves on them.
func fileOf(c interface {
	File() (*os.File, error)
	Close() error
}) (*os.File, error) {
	f, err := c.File()
	_ = c.Close()
	return f, err
}

// inheritedSockets returns the sockets "piavpn run" handed to this core,
// after checking each is the socket it should be. Tests replace it.
var inheritedSockets = func() (*ownSockets, error) {
	s := &ownSockets{
		DNSUDP:     os.NewFile(firstInheritedFD, "dns-udp"),
		DNSTCP:     os.NewFile(firstInheritedFD+1, "dns-tcp"),
		ControlAPI: os.NewFile(firstInheritedFD+2, "control-api"),
	}
	if err := s.check(); err != nil {
		return nil, fmt.Errorf("piavpn core runs only under 'piavpn run', which hands it piavpn's own sockets: %w", err)
	}
	return s, nil
}

// check makes sure each socket is bound where it should be, with the kind
// it should have.
func (s *ownSockets) check() error {
	if s.DNSUDP == nil || s.DNSTCP == nil || s.ControlAPI == nil {
		return errors.New("a socket is missing")
	}
	pc, err := net.FilePacketConn(s.DNSUDP)
	if err != nil {
		return fmt.Errorf("DNS (UDP): %w", err)
	}
	got := pc.LocalAddr().String()
	_ = pc.Close()
	if _, ok := pc.(*net.UDPConn); !ok || got != dnsAddr.String() {
		return fmt.Errorf("DNS (UDP) is %s, want udp %s", got, dnsAddr)
	}
	for _, l := range []struct {
		name string
		f    *os.File
		want netip.AddrPort
	}{{"DNS (TCP)", s.DNSTCP, dnsAddr}, {"control API", s.ControlAPI, controlAPIAddr}} {
		ln, err := net.FileListener(l.f)
		if err != nil {
			return fmt.Errorf("%s: %w", l.name, err)
		}
		got := ln.Addr().String()
		_ = ln.Close()
		if got != l.want.String() {
			return fmt.Errorf("%s is %s, want tcp %s", l.name, got, l.want)
		}
	}
	return nil
}

// dnsListener opens the inherited DNS sockets for the forwarder, as new
// duplicates each time, so its retry loop never binds the port.
func (s *ownSockets) dnsListener() dns.Listener {
	return func() (net.PacketConn, net.Listener, error) {
		pc, err := net.FilePacketConn(s.DNSUDP)
		if err != nil {
			return nil, nil, err
		}
		l, err := net.FileListener(s.DNSTCP)
		if err != nil {
			_ = pc.Close()
			return nil, nil, err
		}
		return pc, l, nil
	}
}

// controlAPIListener opens the inherited control API socket, the same way.
func (s *ownSockets) controlAPIListener() (net.Listener, error) {
	return net.FileListener(s.ControlAPI)
}
