package firewall

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// liveEgress is the egress table as the kernel lists it (Linux 7.0, nft 1.1.7).
func liveEgress(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/egress-live.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestVerifyEgressAcceptsTheLiveTable(t *testing.T) {
	live := liveEgress(t)
	if p := verifyEgress([]byte(live)); len(p) > 0 {
		t.Errorf("unexpected problems: %v", p)
	}
	// Without iproute2's rt_realms, nft lists realm 0 as a number.
	numeric := strings.Replace(live, `"right": "cosmos"`, `"right": 0`, 1)
	if p := verifyEgress([]byte(numeric)); len(p) > 0 {
		t.Errorf("realm 0 as a number: unexpected problems: %v", p)
	}
}

// Each case changes the live table the way something with NET_ADMIN could,
// or the kernel would on its own, and must be reported.
func TestVerifyEgressFindsChanges(t *testing.T) {
	const anyUDP = `{"rule": {"family": "netdev", "table": "piavpn_egress", "chain": "eth0", "handle": 9, "expr": [` +
		`{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "udp"}}, {"accept": null}]}}, `
	const jump = `{"rule": {"family": "netdev", "table": "piavpn_egress", "chain": "eth0", "handle": 9, "expr": [` +
		`{"jump": {"target": "elsewhere"}}]}}, `
	firstRule := `{"rule": {"family": "netdev", "table": "piavpn_egress", "chain": "eth0", "handle": 5`
	tests := []struct {
		name, old, new, want string
	}{
		{"policy accept", `"policy": "drop"`, `"policy": "accept"`, "policy drop"},
		{"device removed", `"dev": "eth0", `, ``, "on no device"},
		{"another device", `"dev": "eth0"`, `"dev": "eth1"`, `on "eth1"`},
		{"ingress hook", `"hook": "egress"`, `"hook": "ingress"`, "egress hook"},
		{"chain renamed", `"name": "eth0", "handle": 1`, `"name": "other", "handle": 1`, "chain eth0 is missing"},
		{"an accept of its own", firstRule, anyUDP + firstRule, "accept rule is not one of the allowed ones"},
		{"a jump", firstRule, jump + firstRule, "passes packets on"},
		{"any routed packet, whatever its mark", `{"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": {"set": [1, 20816, 51820]}}}, `, ``, "accept rule is not one of the allowed ones"},
		{"another mark", `"set": [1, 20816, 51820]`, `"set": [0, 1, 20816, 51820]`, "accept rule is not one of the allowed ones"},
		{"another realm", `"right": "cosmos"`, `"right": 7`, "accept rule is not one of the allowed ones"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			live := liveEgress(t)
			if !strings.Contains(live, tt.old) {
				t.Fatalf("the fixture has no %q", tt.old)
			}
			p := verifyEgress([]byte(strings.Replace(live, tt.old, tt.new, 1)))
			if len(p) == 0 || !strings.Contains(strings.Join(p, "; "), tt.want) {
				t.Errorf("problems %v; want one containing %q", p, tt.want)
			}
		})
	}
	if p := verifyEgress([]byte("not json")); len(p) == 0 {
		t.Error("an unreadable listing passed")
	}
}

// egressNFT answers nft calls for the egress table.
type egressNFT struct {
	listing  string
	applyErr error
	listErr  error
	calls    []string
}

func (n *egressNFT) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	call := strings.Join(args, " ")
	n.calls = append(n.calls, call)
	switch call {
	case "-c -f -", "-f -":
		if stdin != egressScript {
			return nil, errors.New("unexpected script")
		}
		return nil, n.applyErr
	case "-j list table netdev piavpn_egress":
		return []byte(n.listing), n.listErr
	}
	return nil, errors.New("unexpected nft call: " + call)
}

func TestApplyEgress(t *testing.T) {
	ctx := context.Background()
	live := liveEgress(t)
	n := &egressNFT{listing: live}
	if err := ApplyEgress(ctx, n); err != nil {
		t.Fatal(err)
	}
	if strings.Join(n.calls, "|") != "-f -|-j list table netdev piavpn_egress" {
		t.Errorf("calls: %q", n.calls)
	}
	if err := EgressSupported(ctx, n); err != nil {
		t.Errorf("supported: %v", err)
	}

	n = &egressNFT{applyErr: errors.New("Could not process rule: No such file or directory")}
	if err := ApplyEgress(ctx, n); err == nil || !strings.Contains(err.Error(), "applying the egress filter") {
		t.Errorf("failed apply: %v", err)
	}
	if err := EgressSupported(ctx, n); err == nil {
		t.Error("a kernel that refuses the table is reported as supporting it")
	}

	n = &egressNFT{listing: strings.Replace(live, `"policy": "drop"`, `"policy": "accept"`, 1)}
	if err := ApplyEgress(ctx, n); err == nil || !strings.Contains(err.Error(), "fails its invariants") {
		t.Errorf("table read back wrong: %v", err)
	}
	n = &egressNFT{listErr: errors.New("No such file or directory")}
	if p := VerifyEgressLive(ctx, n); len(p) != 1 || !strings.Contains(p[0], "missing or unreadable") {
		t.Errorf("missing table: %v", p)
	}
}

func TestRawFramesDropped(t *testing.T) {
	ctx := context.Background()
	live := liveEgress(t)
	n := &egressNFT{listing: strings.Replace(live, `"name": "raw_frames", "table": "piavpn_egress", "handle": 2, "packets": 0`,
		`"name": "raw_frames", "table": "piavpn_egress", "handle": 2, "packets": 5`, 1)}
	if got, err := RawFramesDropped(ctx, n); err != nil || got != 5 {
		t.Errorf("got %d, %v; want 5", got, err)
	}
	n = &egressNFT{listing: strings.Replace(live, `"raw_frames"`, `"other"`, 1)}
	if _, err := RawFramesDropped(ctx, n); err == nil {
		t.Error("a missing counter read as zero")
	}
	n = &egressNFT{listErr: errors.New("No such file or directory")}
	if _, err := RawFramesDropped(ctx, n); err == nil {
		t.Error("a missing table read as zero")
	}
	n = &egressNFT{listing: "not json"}
	if _, err := RawFramesDropped(ctx, n); err == nil {
		t.Error("an unreadable listing read as zero")
	}
}
