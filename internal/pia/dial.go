package pia

import (
	"context"
	"net"
	"syscall"
	"time"
)

// MarkedDialer returns a dialer whose sockets carry a firewall mark. Setting
// a mark needs NET_ADMIN; only piavpn has it, which is what makes marks a
// safe key for firewall exceptions.
func MarkedDialer(mark int) DialFunc {
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, _ string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
			}); err != nil {
				return err
			}
			return serr
		},
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return d.DialContext(ctx, network, addr)
	}
}
