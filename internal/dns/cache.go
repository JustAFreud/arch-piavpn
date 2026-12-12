package dns

import (
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	cacheEntries = 4096            // at most this many answers
	maxTTL       = time.Hour       // kept at most this long, whatever the TTL
	maxNegative  = 5 * time.Minute // "no such name" kept at most this long
)

// cache keeps answers for their TTL. It is bounded: when full, an arbitrary
// entry makes room.
type cache struct {
	mu      sync.Mutex
	entries map[string]cached
}

type cached struct {
	msg     dnsmessage.Message
	stored  time.Time
	expires time.Time
}

// get returns a copy of the answer for key, its TTLs lowered by its age.
func (c *cache) get(key string, now time.Time) (dnsmessage.Message, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return dnsmessage.Message{}, false
	}
	if !now.Before(e.expires) {
		delete(c.entries, key)
		return dnsmessage.Message{}, false
	}
	age := uint32(min(now.Sub(e.stored), maxTTL) / time.Second) //nolint:gosec // at most an hour
	m := clone(e.msg)
	for _, section := range [][]dnsmessage.Resource{m.Answers, m.Authorities, m.Additionals} {
		for i := range section {
			section[i].Header.TTL -= min(age, section[i].Header.TTL)
		}
	}
	return m, true
}

// put keeps a copy of m, if it may be cached.
func (c *cache) put(key string, m dnsmessage.Message, now time.Time) {
	ttl := cacheTTL(m)
	if ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]cached)
	}
	if _, ok := c.entries[key]; !ok && len(c.entries) >= cacheEntries {
		for k := range c.entries { // map order is random: an arbitrary entry
			delete(c.entries, k)
			break
		}
	}
	c.entries[key] = cached{msg: clone(m), stored: now, expires: now.Add(ttl)}
}

// cacheTTL is how long m may be kept: its lowest TTL for an answer, and
// for "no such name" or "no such record" the SOA's negative TTL (RFC 2308).
// Anything else (failures, truncated answers) is not kept.
func cacheTTL(m dnsmessage.Message) time.Duration {
	if m.Truncated {
		return 0
	}
	switch {
	case m.RCode == dnsmessage.RCodeSuccess && len(m.Answers) > 0:
		lowest := m.Answers[0].Header.TTL
		for _, r := range m.Answers[1:] {
			lowest = min(lowest, r.Header.TTL)
		}
		return min(time.Duration(lowest)*time.Second, maxTTL)
	case m.RCode == dnsmessage.RCodeSuccess, m.RCode == dnsmessage.RCodeNameError:
		for _, r := range m.Authorities {
			if soa, ok := r.Body.(*dnsmessage.SOAResource); ok {
				return min(time.Duration(min(r.Header.TTL, soa.MinTTL))*time.Second, maxNegative)
			}
		}
	}
	return 0
}

// clone copies m's sections, so a copy can be changed (TTLs, records added)
// without changing the original. Record bodies are shared: nothing changes
// them.
func clone(m dnsmessage.Message) dnsmessage.Message {
	m.Questions = append([]dnsmessage.Question(nil), m.Questions...)
	m.Answers = append([]dnsmessage.Resource(nil), m.Answers...)
	m.Authorities = append([]dnsmessage.Resource(nil), m.Authorities...)
	m.Additionals = append([]dnsmessage.Resource(nil), m.Additionals...)
	return m
}
