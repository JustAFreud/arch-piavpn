package dns

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// minUDPSize is what every DNS client takes over UDP.
	minUDPSize = 512
	// ednsSize is the UDP size piavpn offers and asks for (the DNS Flag
	// Day 2020 value: no fragmentation on common paths).
	ednsSize = 1232
	// maxMessage is the protocol's limit, and TCP's.
	maxMessage = 65535
)

// query is what the forwarder keeps of a client's query.
type query struct {
	id       uint16
	question dnsmessage.Question
	rd, cd   bool // recursion desired, checking disabled
	edns     bool // the client sent an OPT record
	do       bool // DNSSEC OK
	udpSize  int  // the largest UDP answer the client takes
}

// parseQuery reads a client's query. ok is false for a message that must
// not be answered at all: too short to have a header, or itself an answer
// (answering answers invites loops and reflection). Otherwise a non-zero
// rcode is the refusal to send.
func parseQuery(msg []byte) (q query, rcode dnsmessage.RCode, ok bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.Response {
		return q, 0, false
	}
	q.id, q.rd, q.cd, q.udpSize = h.ID, h.RecursionDesired, h.CheckingDisabled, minUDPSize
	if h.OpCode != 0 {
		return q, dnsmessage.RCodeNotImplemented, true
	}
	questions, err := p.AllQuestions()
	if err != nil || len(questions) != 1 {
		return q, dnsmessage.RCodeFormatError, true
	}
	q.question = questions[0]
	if err := p.SkipAllAnswers(); err != nil {
		return q, dnsmessage.RCodeFormatError, true
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return q, dnsmessage.RCodeFormatError, true
	}
	if err := q.readEDNS(&p); err != nil {
		return q, dnsmessage.RCodeFormatError, true
	}
	switch {
	case q.question.Class != dnsmessage.ClassINET:
		return q, dnsmessage.RCodeNotImplemented, true
	case q.question.Type == typeAXFR || q.question.Type == typeIXFR:
		return q, dnsmessage.RCodeRefused, true // zone transfers: never through a forwarder
	}
	return q, dnsmessage.RCodeSuccess, true
}

// readEDNS reads the additional section for the client's OPT record: its
// UDP size and DNSSEC flag.
func (q *query) readEDNS(p *dnsmessage.Parser) error {
	for {
		rh, err := p.AdditionalHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return nil
		}
		if err != nil {
			return err
		}
		if rh.Type == dnsmessage.TypeOPT {
			q.edns = true
			q.udpSize = min(max(int(rh.Class), minUDPSize), ednsSize)
			q.do = rh.DNSSECAllowed()
		}
		if err := p.SkipAdditional(); err != nil {
			return err
		}
	}
}

// Zone transfer types, which dnsmessage does not name.
const (
	typeIXFR dnsmessage.Type = 251
	typeAXFR dnsmessage.Type = 252
)

// cacheKey: answers differ by name (case-insensitive), type, and the DNSSEC
// flags.
func (q query) cacheKey() string {
	return fmt.Sprintf("%s|%d|%t|%t", lowerASCII(q.question.Name.String()), q.question.Type, q.do, q.cd)
}

// upstreamQuery builds the query piavpn sends upstream with ID id. It is
// built anew rather than passed on, so nothing else from the client goes
// out: no other EDNS options (such as a client subnet), no other records.
func (q query) upstreamQuery(id uint16) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true, CheckingDisabled: q.cd})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q.question); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(ednsSize, dnsmessage.RCodeSuccess, q.do); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return b.Finish()
}

// checkAnswer parses an upstream answer and checks that it answers the
// query piavpn sent: an answer, with ID id, to the same question. The OPT
// record is removed: it describes the upstream hop, not the client's.
func checkAnswer(raw []byte, id uint16, q dnsmessage.Question) (dnsmessage.Message, error) {
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil {
		return m, fmt.Errorf("unreadable answer: %w", err)
	}
	switch {
	case !m.Response:
		return m, errors.New("the answer is a query")
	case m.ID != id:
		return m, errors.New("the answer has another query's ID")
	case len(m.Questions) != 1 || !sameQuestion(m.Questions[0], q):
		return m, errors.New("the answer is to another question")
	}
	additionals := m.Additionals[:0]
	for _, r := range m.Additionals {
		if r.Header.Type != dnsmessage.TypeOPT {
			additionals = append(additionals, r)
		}
	}
	m.Additionals = additionals
	return m, nil
}

func sameQuestion(a, b dnsmessage.Question) bool {
	return a.Type == b.Type && a.Class == b.Class && strings.EqualFold(a.Name.String(), b.Name.String())
}

// reply turns an answer into the reply to q: q's ID and flags, an OPT
// record if the client sent one, and truncated (TC set, no records) if it
// is larger than limit.
func (q query) reply(m dnsmessage.Message, limit int) []byte {
	m.ID = q.id
	m.RecursionDesired = q.rd
	m.RecursionAvailable = true
	m.Questions = []dnsmessage.Question{q.question} // the client's own spelling
	if q.edns {
		m.Additionals = append(m.Additionals, q.opt())
	}
	if msg, err := m.Pack(); err == nil && len(msg) <= limit {
		return msg
	}
	// Too large (or unpackable): the client retries over TCP.
	m.Truncated = true
	m.Answers, m.Authorities, m.Additionals = nil, nil, nil
	if q.edns {
		m.Additionals = []dnsmessage.Resource{q.opt()}
	}
	msg, err := m.Pack()
	if err != nil {
		return q.refusal(dnsmessage.RCodeServerFailure)
	}
	return msg
}

// refusal is an answer to q with rcode and no records.
func (q query) refusal(rcode dnsmessage.RCode) []byte {
	m := dnsmessage.Message{
		Header: dnsmessage.Header{ID: q.id, Response: true, RecursionDesired: q.rd, RecursionAvailable: true, RCode: rcode},
	}
	if q.question.Name.Length > 0 {
		m.Questions = []dnsmessage.Question{q.question}
	}
	if q.edns {
		m.Additionals = []dnsmessage.Resource{q.opt()}
	}
	msg, err := m.Pack()
	if err != nil {
		// Only the header then: always packable.
		msg, _ = (&dnsmessage.Message{Header: m.Header}).Pack()
	}
	return msg
}

// opt is piavpn's OPT record for the client.
func (q query) opt() dnsmessage.Resource {
	var h dnsmessage.ResourceHeader
	_ = h.SetEDNS0(ednsSize, dnsmessage.RCodeSuccess, q.do) // cannot fail with these values
	return dnsmessage.Resource{Header: h, Body: &dnsmessage.OPTResource{}}
}

// lowerASCII lowercases A-Z only: DNS names compare without case for ASCII
// letters alone (RFC 4343). strings.ToLower would also fold other bytes,
// so that a crafted name (with the Kelvin sign, say) shared a cache entry
// with a real one.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
