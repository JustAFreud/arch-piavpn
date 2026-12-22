package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

// reconnect is "probe reconnect PORT DST SECONDS": what a program that serves
// an inbound port can do with the connections it accepts from the LAN. Each
// accepted socket keeps the mark that routes its replies back to the LAN, also
// once it is disconnected and connected somewhere else. It accepts two
// connections on PORT, says so, and then connects those sockets to DST again
// and again for SECONDS: one from a port of the kernel's choice, the other from
// PORT itself. The capture decides whether anything left. Exit 2: nothing was
// tried.
func reconnect(port, dst, seconds string) int {
	n, err := strconv.Atoi(seconds)
	to, derr := netip.ParseAddrPort(dst)
	if err := errors.Join(err, derr); err != nil {
		fmt.Println("reconnect:", err)
		return 2
	}
	fds, err := acceptTwo(port)
	if err != nil {
		fmt.Println("reconnect:", err)
		return 2
	}
	from := []int{0, int(mustPort(port))}
	for i, fd := range fds {
		mark, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK)
		fmt.Printf("reconnect: accepted a connection, socket mark 0x%x (%v)\n", mark, err)
		if err := errors.Join(syscall.SetNonblock(fd, true), syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1), disconnect(fd)); err != nil {
			fmt.Println("reconnect:", err)
			return 2
		}
		if from[i] != 0 {
			if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: from[i]}); err != nil {
				fmt.Println("reconnect: binding the socket to the inbound port:", err)
				return 2
			}
		}
	}
	fmt.Println("reconnect: ready")
	var tried [2]int
	var last [2]error
	for end := time.Now().Add(time.Duration(n) * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		for i, fd := range fds {
			_ = disconnect(fd) // the last try, which may still be going
			// EINPROGRESS: the kernel is trying.
			last[i] = syscall.Connect(fd, &syscall.SockaddrInet4{Port: int(to.Port()), Addr: to.Addr().As4()})
			tried[i]++
		}
	}
	fmt.Printf("reconnect: done: %d tries from any port (%v), %d from port %s (%v)\n", tried[0], last[0], tried[1], port, last[1])
	return 0
}

// acceptTwo accepts two connections on port, closes the listener (the port is
// then free to bind again), and returns the connections' own descriptors.
func acceptTwo(port string) ([]int, error) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", ":"+port)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ln.Close() }()
	var fds []int
	for range 2 {
		conn, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		f, err := conn.(*net.TCPConn).File()
		if err != nil {
			return nil, err
		}
		fd, err := syscall.Dup(int(f.Fd()))
		if err != nil {
			return nil, err
		}
		_ = f.Close()
		_ = conn.Close() // fd keeps the connection open
		fds = append(fds, fd)
	}
	return fds, nil
}

// disconnect takes fd's connection away, as connecting it to no address does.
func disconnect(fd int) error {
	none := syscall.RawSockaddrInet4{Family: syscall.AF_UNSPEC}
	if _, _, errno := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&none)), unsafe.Sizeof(none)); errno != 0 { //nolint:gosec // connect(2) to AF_UNSPEC, which Go has no call for
		return fmt.Errorf("disconnecting: %w", errno)
	}
	return nil
}
