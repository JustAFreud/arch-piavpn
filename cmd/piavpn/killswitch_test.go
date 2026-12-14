package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
)

// scriptedNFT is an nft whose ruleset changes fail; listing the table returns
// live (none: the table does not exist).
type scriptedNFT struct {
	calls *[]string
	live  []byte
}

func (n scriptedNFT) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	*n.calls = append(*n.calls, "nft "+strings.Join(args, " "))
	if len(args) > 0 && args[0] == "-j" && n.live != nil {
		return n.live, nil
	}
	return nil, errors.New("Error: Could not process rule: Operation not supported")
}

// recordingNetlink keeps the rules and routes it is given, or fails every
// change when fail is set (no NET_ADMIN).
type recordingNetlink struct {
	calls  *[]string
	fail   bool
	rules  []netlink.Rule
	routes []netlink.Route
}

func (n *recordingNetlink) change(what string) error {
	*n.calls = append(*n.calls, what)
	if n.fail {
		return errors.New("operation not permitted")
	}
	return nil
}

func (n *recordingNetlink) RuleList(int) ([]netlink.Rule, error) {
	return n.rules, n.change("netlink RuleList")
}

func (n *recordingNetlink) RuleAdd(r *netlink.Rule) error {
	if err := n.change("netlink RuleAdd"); err != nil {
		return err
	}
	n.rules = append(n.rules, *r)
	return nil
}

func (n *recordingNetlink) RuleDel(*netlink.Rule) error { return n.change("netlink RuleDel") }

func (n *recordingNetlink) RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error) {
	return n.routes, n.change("netlink RouteListFiltered")
}

func (n *recordingNetlink) RouteDel(*netlink.Route) error { return n.change("netlink RouteDel") }

func (n *recordingNetlink) LinkByName(string) (netlink.Link, error) {
	return nil, netlink.LinkNotFoundError{}
}

func (n *recordingNetlink) RouteReplace(r *netlink.Route) error {
	if err := n.change("netlink RouteReplace"); err != nil {
		return err
	}
	n.routes = append(n.routes, *r)
	return nil
}

// A host kernel that cannot load the firewall must still get the routing
// layer, which keeps traffic from the internet on its own. Before, Close
// stopped at the firewall's error and the namespace stayed open.
func TestCloseInstallsRoutingWhenTheFirewallFails(t *testing.T) {
	var calls []string
	nl := &recordingNetlink{calls: &calls}
	ks := newSystemKillSwitch(scriptedNFT{calls: &calls}, nl)

	err := ks.Close(context.Background())
	if err == nil || !strings.Contains(err.Error(), "firewall") {
		t.Fatalf("Close = %v; it must report the firewall's failure", err)
	}
	if errors.Is(err, errNetworkOpen) {
		t.Errorf("Close reports an open network although the routing is in place: %v", err)
	}
	if p := netcfg.Check(nl); len(p) > 0 {
		t.Errorf("routing not installed: %v (calls %v)", p, calls)
	}
	first := slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, "nft") })
	if first >= 0 && slices.ContainsFunc(calls[first:], func(c string) bool { return strings.Contains(c, "Add") || strings.Contains(c, "Replace") }) {
		t.Errorf("routing went in after nft; it must go first, as it needs no nft: %v", calls)
	}
}

// Neither layer can be installed (no NET_ADMIN): Close says so, and the
// parent exits on it.
func TestCloseReportsAnOpenNetwork(t *testing.T) {
	var calls []string
	ks := newSystemKillSwitch(scriptedNFT{calls: &calls}, &recordingNetlink{calls: &calls, fail: true})
	if err := ks.Close(context.Background()); !errors.Is(err, errNetworkOpen) {
		t.Errorf("Close = %v, want errNetworkOpen", err)
	}
}

// A closed table from an earlier run still holds, so the network is not
// open even if nothing can be installed now (the core restarted, say).
func TestCloseWithAnEarlierTableIsNotOpen(t *testing.T) {
	live, err := os.ReadFile("../../internal/firewall/testdata/live-full.json")
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	ks := newSystemKillSwitch(scriptedNFT{calls: &calls, live: live}, &recordingNetlink{calls: &calls, fail: true})
	err = ks.Close(context.Background())
	if err == nil || errors.Is(err, errNetworkOpen) {
		t.Errorf("Close = %v; want an error that is not errNetworkOpen", err)
	}
}
