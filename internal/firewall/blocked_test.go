package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
)

// withBlocked returns the live fixture as the kernel lists it after
// dropping packets: a blocked_egress count, and destinations in blocked_dst
// (in nft's JSON shape, checked against nft 1.1.7).
func withBlocked(t *testing.T) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(liveFixture(t), &doc); err != nil {
		t.Fatal(err)
	}
	elem := func(addr, proto string, port, packets int) any {
		return map[string]any{"elem": map[string]any{
			"val":     map[string]any{"concat": []any{addr, proto, port}},
			"expires": 3500,
			"counter": map[string]any{"packets": packets, "bytes": packets * 60},
		}}
	}
	found := 0
	for _, item := range doc["nftables"].([]any) {
		m := item.(map[string]any)
		if c, ok := m["counter"].(map[string]any); ok && c["name"] == "blocked_egress" {
			c["packets"] = 9
			found++
		}
		if s, ok := m["set"].(map[string]any); ok && s["name"] == blockedSet {
			s["count"] = 3
			s["elem"] = []any{
				elem("192.168.1.1", "udp", 1900, 2),
				elem("8.8.4.4", "tcp", 853, 5),
				elem("192.0.2.9", "tcp", 443, 1),
			}
			found++
		}
	}
	if found != 2 {
		t.Fatal("the fixture has no blocked_egress counter or blocked_dst set; regenerate it")
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestBlockedEgress(t *testing.T) {
	b, err := BlockedEgress(context.Background(), &fakeNFT{live: withBlocked(t)})
	if err != nil {
		t.Fatal(err)
	}
	if b.Packets != 9 || len(b.To) != 3 {
		t.Fatalf("Blocked = %+v", b)
	}
	first := b.To[0]
	if first.Addr.String() != "8.8.4.4" || first.Proto != "tcp" || first.Port != 853 || first.Packets != 5 {
		t.Errorf("first destination = %+v, want the one with most packets", first)
	}
	if b.To[2].Packets != 1 {
		t.Errorf("not sorted by packets: %+v", b.To)
	}

	// Nothing blocked yet: the fixture as applied.
	b, err = BlockedEgress(context.Background(), &fakeNFT{live: liveFixture(t)})
	if err != nil || b.Packets != 0 || len(b.To) != 0 {
		t.Errorf("fresh table: %+v, %v", b, err)
	}
	if _, err := BlockedEgress(context.Background(), &fakeNFT{}); err == nil {
		t.Error("no table: no error")
	}
	if _, err := parseBlocked([]byte("{")); err == nil {
		t.Error("bad JSON: no error")
	}
}

func TestBlockedDestinationsAreNotDrift(t *testing.T) {
	nft := &fakeNFT{live: liveFixture(t)}
	fw := New(nft)
	if err := fw.Apply(context.Background(), goldenSpecs["full"]); err != nil {
		t.Fatal(err)
	}
	nft.live = withBlocked(t)
	if p := fw.Check(context.Background()); len(p) != 0 {
		t.Errorf("destinations the kernel recorded reported as drift: %v", p)
	}
	// Other sets' elements still count: a changed endpoint is drift.
	nft.live = bytes.Replace(withBlocked(t), []byte(`"198.51.100.7",1337`), []byte(`"203.0.113.66",1337`), 1)
	if bytes.Equal(nft.live, withBlocked(t)) {
		t.Fatal("the endpoint was not found in the fixture")
	}
	if p := fw.Check(context.Background()); len(p) == 0 {
		t.Error("a changed endpoint set is not reported")
	}
}
