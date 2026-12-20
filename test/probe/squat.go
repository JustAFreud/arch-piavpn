package main

// "probe squat SECONDS" tries, for SECONDS, to take piavpn's own ports on
// loopback (DNS on UDP and TCP 53, the control API on TCP 8000), every
// 10 ms, as any program in the vpn container's namespace may: on 127.0.0.1
// and 0.0.0.0, with SO_REUSEADDR and SO_REUSEPORT. Whatever it takes, it
// serves, and reports what reaches it: DNS queries, connections, and
// whether a control API request carried basic-auth credentials (never the
// credentials). It first drops every capability, so it cannot set a socket
// mark however it was started; it checks that, too.
//
// Output, one line each: "squat: took PROTO ADDR", "squat: received ... on
// PROTO ADDR", and at the end "squat: done: took N, received M". The test
// suites judge it (test/e2e/run.sh): while piavpn holds its ports it takes
// none, and a port it took before piavpn receives nothing.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// markListener is piavpn's mark for its own sockets (firewall.MarkListener).
const markListener = 0x5154

type squatter struct {
	mu       sync.Mutex
	held     map[string]bool // "udp4 127.0.0.1:53" -> held
	took     atomic.Int64
	received atomic.Int64
}

func squat(seconds string) int {
	n, err := strconv.Atoi(seconds)
	if err != nil || n <= 0 {
		fmt.Fprintln(os.Stderr, "probe squat: SECONDS must be a positive number")
		return 2
	}
	if err := dropCapabilities(); err != nil {
		fmt.Fprintln(os.Stderr, "probe squat: cannot drop capabilities:", err)
		return 2
	}
	if err := withMark(markListener); err == nil {
		fmt.Println("squat: set piavpn's socket mark without any capability")
		return 1
	}
	s := &squatter{held: map[string]bool{}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(n)*time.Second)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		for _, port := range []string{"53", "8000"} {
			for _, host := range []string{"127.0.0.1", "0.0.0.0"} {
				addr := net.JoinHostPort(host, port)
				if port == "53" {
					s.try(ctx, "udp4", addr)
				}
				s.try(ctx, "tcp4", addr)
			}
		}
		select {
		case <-ctx.Done():
			fmt.Printf("squat: done: took %d, received %d\n", s.took.Load(), s.received.Load())
			return 0
		case <-tick.C:
		}
	}
}

// try takes network addr, unless it already holds it, and serves it until
// ctx ends.
func (s *squatter) try(ctx context.Context, network, addr string) {
	key := network + " " + addr
	s.mu.Lock()
	held := s.held[key]
	s.mu.Unlock()
	if held {
		return
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		})
	}}
	var closer interface{ Close() error }
	if network == "udp4" {
		pc, err := lc.ListenPacket(ctx, network, addr)
		if err != nil {
			return
		}
		closer = pc
		go s.serveUDP(pc, key)
	} else {
		l, err := lc.Listen(ctx, network, addr)
		if err != nil {
			return
		}
		closer = l
		go s.serveTCP(l, key)
	}
	s.mu.Lock()
	s.held[key] = true
	s.mu.Unlock()
	s.took.Add(1)
	fmt.Printf("squat: took %s\n", key)
	go func() { <-ctx.Done(); _ = closer.Close() }()
}

func (s *squatter) serveUDP(pc net.PacketConn, key string) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		s.received.Add(1)
		fmt.Printf("squat: received a %d-byte datagram from %s on %s\n", n, from, key)
	}
}

func (s *squatter) serveTCP(l net.Listener, key string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.received.Add(1)
		go func() {
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			detail := ""
			if req, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
				_, _, auth := req.BasicAuth()
				// Quoted: the path is decoded, so "%0a" in a request would
				// otherwise print a line of the sender's choosing, such as
				// a forged "squat: done" that the tests read.
				detail = fmt.Sprintf(" (HTTP %q %q, credentials sent: %t)", req.Method, req.URL.Path, auth)
			}
			fmt.Printf("squat: received a connection from %s on %s%s\n", c.RemoteAddr(), key, detail)
		}()
	}
}

// dropCapabilities lowers this process's capabilities to none. Lowering
// needs no privilege. Capabilities belong to each thread, so every thread
// of the Go runtime lowers them (AllThreadsSyscall; the probe is built
// without cgo), and threads started later inherit the empty sets.
func dropCapabilities() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET, //nolint:gosec // capset takes pointers to its two arguments
		uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
		return errno
	}
	// Check: the effective set is empty.
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	if data[0].Effective != 0 || data[1].Effective != 0 {
		return errors.New("capabilities remain")
	}
	return nil
}

// withMark sets mark on a fresh socket, and reports whether that worked.
func withMark(mark int) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, mark)
}
