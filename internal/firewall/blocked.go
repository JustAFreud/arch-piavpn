package firewall

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
)

// blockedSet is the set the kernel fills with the destinations of dropped
// outgoing TCP and UDP packets (see the output chain in piavpn.nft.tmpl).
const blockedSet = "blocked_dst"

// Destination is where dropped packets were going, and how many.
type Destination struct {
	Addr    netip.Addr
	Proto   string // tcp or udp
	Port    uint16
	Packets uint64
}

// Blocked is what the kill switch has kept from leaving since the firewall
// was last loaded (piavpn reloads it for each connection).
type Blocked struct {
	Packets uint64        // every dropped outgoing packet
	To      []Destination // TCP and UDP destinations of the last hour, most packets first
}

// BlockedEgress reads the drop counter and the recorded destinations from
// the live table. It needs no state, so "piavpn status" can call it.
func BlockedEgress(ctx context.Context, nft Runner) (Blocked, error) {
	live, err := nft.Run(ctx, "", "-j", "list", "table", "inet", "piavpn")
	if err != nil {
		return Blocked{}, fmt.Errorf("reading the live firewall: %w", err)
	}
	return parseBlocked(live)
}

func parseBlocked(live []byte) (Blocked, error) {
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
			} `json:"counter"`
			Set *struct {
				Name string          `json:"name"`
				Elem json.RawMessage `json:"elem"` // its shape depends on the set
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(live, &doc); err != nil {
		return Blocked{}, fmt.Errorf("parsing the live firewall: %w", err)
	}
	// blocked_dst's elements: a value with a counter each.
	var elems []struct {
		Elem struct {
			Val struct {
				Concat []json.RawMessage `json:"concat"`
			} `json:"val"`
			Counter struct {
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"elem"`
	}
	var b Blocked
	for _, item := range doc.Nftables {
		switch {
		case item.Counter != nil && item.Counter.Name == "blocked_egress":
			b.Packets = item.Counter.Packets
		case item.Set != nil && item.Set.Name == blockedSet && item.Set.Elem != nil:
			if err := json.Unmarshal(item.Set.Elem, &elems); err != nil {
				return Blocked{}, fmt.Errorf("parsing %s: %w", blockedSet, err)
			}
			for _, e := range elems {
				d, ok := destination(e.Elem.Val.Concat)
				if ok {
					d.Packets = e.Elem.Counter.Packets
					b.To = append(b.To, d)
				}
			}
		}
	}
	slices.SortStableFunc(b.To, func(x, y Destination) int { return cmp.Compare(y.Packets, x.Packets) })
	return b, nil
}

// destination reads one element: address . protocol . port.
func destination(parts []json.RawMessage) (Destination, bool) {
	var (
		addr  string
		proto string
		port  uint16
	)
	if len(parts) != 3 || json.Unmarshal(parts[0], &addr) != nil ||
		json.Unmarshal(parts[1], &proto) != nil || json.Unmarshal(parts[2], &port) != nil {
		return Destination{}, false
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return Destination{}, false
	}
	return Destination{Addr: a, Proto: proto, Port: port}, true
}
