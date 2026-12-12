package dns

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Canary checks that the forwarder at addr gets answers through the tunnel.
// It asks for a name that exists nowhere and is new each time, so only the
// upstream can answer it, never a cache. Any answer but SERVFAIL passes;
// "no such name" is the usual one.
func Canary(ctx context.Context, addr string) error {
	var label [6]byte
	_, _ = rand.Read(label[:]) // never fails (crypto/rand)
	name, err := dnsmessage.NewName(fmt.Sprintf("piavpn-canary-%x.invalid.", label))
	if err != nil {
		return err
	}
	q := query{id: randomID(), question: dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}
	msg, err := q.upstreamQuery(q.id)
	if err != nil {
		return err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	buf := make([]byte, maxMessage)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return fmt.Errorf("no DNS answer from %s: %w", addr, err)
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil || !h.Response || h.ID != q.id {
			continue // not the answer to this query
		}
		switch h.RCode {
		case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
			return nil
		case dnsmessage.RCodeServerFailure:
			return errors.New("DNS answers SERVFAIL: the DNS upstream cannot be reached through the tunnel")
		default:
			return fmt.Errorf("DNS answers %v", h.RCode)
		}
	}
}
