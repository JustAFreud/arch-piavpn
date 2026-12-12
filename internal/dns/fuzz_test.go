package dns

import (
	"context"
	"encoding/binary"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// FuzzQuery sends any bytes as a client's query. The forwarder must not
// panic; it answers (with the query's ID, within the size the client
// takes) or stays silent; and only a well-formed query goes upstream.
func FuzzQuery(f *testing.F) {
	for _, o := range []queryOptions{
		{id: 1, name: "example.com."},
		{id: 2, name: "big.example.", edns: 4096, do: true},
		{id: 3, name: "example.com.", qtype: typeAXFR},
		{id: 4, name: "version.bind.", qtype: dnsmessage.TypeTXT, class: dnsmessage.ClassCHAOS},
	} {
		f.Add(buildQuery(f, o), false)
	}
	f.Add([]byte{0, 1, 2}, true)
	f.Fuzz(func(t *testing.T, msg []byte, tcp bool) {
		u := newUpstream()
		fw, _ := newForwarder(u, newClock())
		reply := fw.Answer(context.Background(), msg, tcp)
		if reply == nil {
			if u.calls() != 0 {
				t.Error("an unanswered query went upstream")
			}
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(reply)
		if err != nil {
			t.Fatalf("unreadable reply %x: %v", reply, err)
		}
		if !h.Response || h.ID != binary.BigEndian.Uint16(msg) {
			t.Errorf("reply header %+v to a query with ID %d", h, binary.BigEndian.Uint16(msg))
		}
		if !tcp && len(reply) > ednsSize {
			t.Errorf("UDP reply of %d bytes", len(reply))
		}
		if u.calls() > 0 {
			if q, rcode, ok := parseQuery(msg); !ok || rcode != dnsmessage.RCodeSuccess {
				t.Errorf("a query refused locally (%v) went upstream: %+v", rcode, q)
			}
		}
	})
}

// FuzzUpstreamAnswer answers a fixed query with any bytes. The forwarder
// must not panic, and must pass on only answers to the question it asked.
func FuzzUpstreamAnswer(f *testing.F) {
	q := buildQuery(f, queryOptions{id: 7, name: "example.com.", edns: 1232})
	f.Add(newUpstream().resolve(q))
	f.Add([]byte("not dns"))
	f.Fuzz(func(t *testing.T, answer []byte) {
		u := newUpstream()
		u.answer = func(sent []byte) ([]byte, error) {
			// Give the fuzzed answer the ID piavpn sent, or ID checks
			// would reject nearly everything.
			if len(answer) >= 2 && len(sent) >= 2 {
				answer = append([]byte(nil), answer...)
				copy(answer, sent[:2])
			}
			return answer, nil
		}
		fw, _ := newForwarder(u, newClock())
		reply := fw.Answer(context.Background(), q, false)
		var m dnsmessage.Message
		if err := m.Unpack(reply); err != nil {
			t.Fatalf("unreadable reply %x: %v", reply, err)
		}
		if m.ID != 7 || len(m.Questions) != 1 || m.Questions[0].Name.String() != "example.com." {
			t.Errorf("reply %+v questions %+v", m.Header, m.Questions)
		}
		if len(reply) > ednsSize {
			t.Errorf("UDP reply of %d bytes", len(reply))
		}
	})
}
