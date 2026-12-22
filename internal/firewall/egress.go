package firewall

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
)

// The egress filter (egress.nft) drops frames written to eth0 without the
// IP stack, which table inet piavpn cannot see: a container in the
// namespace with NET_RAW can send them through a packet socket. It also drops
// what the IP stack sends without one of the marks that table lets out, which
// matters if the table is ever missing. It holds no state, so it is the same
// table in every state of the gateway.
//
//go:embed egress.nft
var egressScript string

const (
	egressTable      = "piavpn_egress"
	egressChain      = "eth0"
	rawFramesCounter = "raw_frames"
)

// egressMarks is how nft lists the marks that may leave: MarkWebUI,
// MarkBootstrap and MarkWireGuard.
const egressMarks = `meta mark == {"set":[1,20816,51820]}`

// egressShapes are the accepts the egress chain may have: packets with one of
// the marks and a route (the realm of every route here is 0, which nft lists
// by its name in iproute2's rt_realms, "cosmos"), and ARP.
var egressShapes = [][]string{
	{egressMarks, `meta rtclassid == 0`},
	{egressMarks, `meta rtclassid == "cosmos"`},
	{`ether type == "arp"`},
}

// EgressSupported asks nft to check the egress table without committing it
// (nft -c); nil means this kernel can load it. Kernels before 5.16 have no
// egress hook, and kernels built without route realms cannot match routes.
func EgressSupported(ctx context.Context, nft Runner) error {
	_, err := nft.Run(ctx, egressScript, "-c", "-f", "-")
	return err
}

// ApplyEgress replaces the egress table, in one transaction, then reads it
// back and checks it.
func ApplyEgress(ctx context.Context, nft Runner) error {
	if _, err := nft.Run(ctx, egressScript, "-f", "-"); err != nil {
		return fmt.Errorf("applying the egress filter: %w", err)
	}
	if p := VerifyEgressLive(ctx, nft); len(p) > 0 {
		return fmt.Errorf("applied egress filter fails its invariants: %s", strings.Join(p, "; "))
	}
	return nil
}

// VerifyEgressLive reads the live egress table and checks it.
func VerifyEgressLive(ctx context.Context, nft Runner) []string {
	live, err := listEgress(ctx, nft)
	if err != nil {
		return []string{err.Error()}
	}
	return VerifyEgress(live)
}

func listEgress(ctx context.Context, nft Runner) ([]byte, error) {
	live, err := nft.Run(ctx, "", "-j", "list", "table", "netdev", egressTable)
	if err != nil {
		return nil, fmt.Errorf("the egress filter table is missing or unreadable: %w", err)
	}
	return live, nil
}

// VerifyEgress checks a live egress table ("nft -j list table netdev
// piavpn_egress"): its chain is a filter chain on eth0's egress hook with
// policy drop, and accepts only marked packets with a route, and ARP. A chain whose
// device went away (the interface was removed) lists no device, and fails.
func VerifyEgress(liveJSON []byte) []string {
	rs, err := parseRuleset(liveJSON)
	if err != nil {
		return []string{"egress filter: " + err.Error()}
	}
	c, ok := rs.chains[egressChain]
	dev := "no device"
	if len(c.Dev) > 0 {
		dev = compact(c.Dev)
	}
	switch {
	case !ok:
		return []string{"egress filter: chain eth0 is missing"}
	case c.Type != "filter" || c.Hook != "egress" || c.Policy != "drop" || dev != `"eth0"`:
		return []string{fmt.Sprintf("egress filter: chain eth0 must be a filter chain on eth0's egress hook with policy drop (is %s/%s/%s on %s)",
			c.Type, c.Hook, c.Policy, dev)}
	}
	return checkAccepts(rs, egressChain, egressShapes)
}

// RawFramesDropped reads how many frames the egress filter has dropped
// since it was loaded.
func RawFramesDropped(ctx context.Context, nft Runner) (uint64, error) {
	live, err := listEgress(ctx, nft)
	if err != nil {
		return 0, err
	}
	return parseCounter(live, rawFramesCounter)
}

// parseCounter returns the packets of a named counter in a table listing.
func parseCounter(live []byte, name string) (uint64, error) {
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(live, &doc); err != nil {
		return 0, fmt.Errorf("parsing the firewall: %w", err)
	}
	for _, item := range doc.Nftables {
		if item.Counter != nil && item.Counter.Name == name {
			return item.Counter.Packets, nil
		}
	}
	return 0, fmt.Errorf("counter %s is missing", name)
}
