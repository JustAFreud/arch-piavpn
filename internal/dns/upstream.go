package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

// Upstream sends one query and returns the raw answer.
type Upstream interface {
	Exchange(ctx context.Context, query []byte) ([]byte, error)
	// Reset drops kept connections: they went through a tunnel that is gone.
	Reset()
}

// DialFunc opens a connection. piavpn's dialers mark their sockets: here, to
// send them through the tunnel, past the port-53 redirect; for calls to PIA
// before the tunnel is up, so the firewall lets them out (package pia).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// DoH sends queries over DNS-over-HTTPS (RFC 8484), by the upstreams'
// fixed addresses, moving to the next when one fails or is slow (see
// failover). Connections are kept and reused (HTTP/2), and checked with
// pings, so a dead one is dropped. piavpn's bootstrap lookups use it too
// (pia.DoHResolver), with NoKeepAlive.
type DoH struct {
	Upstreams []config.Upstream
	Dial      DialFunc
	Roots     *x509.CertPool // nil means the system's roots
	// NoKeepAlive makes a new connection for every query, with HTTP/2 too:
	// for lookups while the tunnel is down, when the firewall may close the
	// way to an upstream between two queries.
	NoKeepAlive bool

	once     sync.Once
	clients  []*http.Client
	failover failover
}

func (d *DoH) init() {
	d.once.Do(func() {
		for _, u := range d.Upstreams {
			addr := net.JoinHostPort(u.Addr.String(), "443")
			d.clients = append(d.clients, &http.Client{
				// A redirect is a failed upstream, never followed: it could
				// send the query elsewhere, or in clear text (http://).
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return d.Dial(ctx, network, addr)
					},
					TLSClientConfig: &tls.Config{RootCAs: d.Roots, ServerName: u.TLSName, MinVersion: tls.VersionTLS12},
					// HTTP/2: some DoH servers (Quad9) answer HTTP/1.1 with 505.
					ForceAttemptHTTP2: true,
					HTTP2:             &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 5 * time.Second},
					IdleConnTimeout:   2 * time.Minute,
					DisableKeepAlives: d.NoKeepAlive,
					Proxy:             nil,
				},
			})
		}
	})
}

// Exchange implements Upstream.
func (d *DoH) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	d.init()
	if len(d.Upstreams) == 0 {
		return nil, errors.New("no DoH upstreams configured")
	}
	return d.failover.ask(ctx, len(d.Upstreams),
		func(i int) string { return d.Upstreams[i].Addr.String() },
		func(ctx context.Context, i int) ([]byte, error) {
			return d.ask(ctx, d.clients[i], d.Upstreams[i], query)
		})
}

func (d *DoH) ask(ctx context.Context, c *http.Client, u config.Upstream, query []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.URL(), bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.Do(req)
	if err != nil {
		return nil, withoutAnswer(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return readAtMost(resp.Body, maxMessage)
}

// withoutAnswer is an HTTP client's error without the server's text. Go
// quotes an answer that is not valid HTTP, which may echo the query, and these
// errors are logged. So only the kinds that quote nothing are kept.
func withoutAnswer(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var op *net.OpError
	var cert *tls.CertificateVerificationError
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		errors.As(err, &op), errors.As(err, &cert):
		return err
	}
	return errors.New("the connection failed, or the answer is not valid HTTP")
}

// Reset implements Upstream.
func (d *DoH) Reset() {
	d.init()
	for _, c := range d.clients {
		c.CloseIdleConnections()
	}
}

// Plain sends queries as plain DNS, over UDP and, for answers too large
// for UDP, TCP: to fixed resolvers, or to PIA's, which are reachable only
// through the tunnel and change with each connection. It moves to the next
// server when one fails or is slow (see failover).
type Plain struct {
	Servers func() []netip.Addr
	Dial    DialFunc

	failover failover
}

// Exchange implements Upstream.
func (p *Plain) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	servers := p.Servers()
	if len(servers) == 0 {
		return nil, errors.New("no DNS servers known")
	}
	return p.failover.ask(ctx, len(servers),
		func(i int) string { return servers[i].String() },
		func(ctx context.Context, i int) ([]byte, error) {
			addr := netip.AddrPortFrom(servers[i], 53).String()
			answer, err := p.exchange(ctx, "udp", addr, query)
			if err == nil && truncated(answer) {
				answer, err = p.exchange(ctx, "tcp", addr, query)
			}
			return answer, err
		})
}

// exchange sends query on a new connection and reads one answer. Each query
// has its own connection: answers to earlier queries cannot be mistaken for
// this one's.
func (p *Plain) exchange(ctx context.Context, network, addr string, query []byte) ([]byte, error) {
	conn, err := p.Dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if network == "udp" {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		buf := make([]byte, maxMessage)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
	if err := writeFramed(conn, query); err != nil {
		return nil, err
	}
	return readFramed(conn)
}

// Reset implements Upstream: Plain keeps no connections.
func (p *Plain) Reset() {}

// truncated reports whether a DNS message has the TC flag.
func truncated(msg []byte) bool { return len(msg) > 2 && msg[2]&0x02 != 0 }

// writeFramed and readFramed send and read one message over TCP, which
// prefixes each with its length (RFC 1035 4.2.2).
func writeFramed(w io.Writer, msg []byte) error {
	if len(msg) > maxMessage {
		return fmt.Errorf("message longer than %d bytes", maxMessage)
	}
	framed := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(framed, uint16(len(msg))) //nolint:gosec // DNS messages are at most 65535 bytes
	copy(framed[2:], msg)
	_, err := w.Write(framed)
	return err
}

func readFramed(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// readAtMost reads r, failing if it is longer than limit.
func readAtMost(r io.Reader, limit int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, fmt.Errorf("answer longer than %d bytes", limit)
	}
	return b, nil
}
