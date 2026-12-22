package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/JustAFreud/arch-piavpn/internal/firewall"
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

func (n *recordingNetlink) AddrList(netlink.Link, int) ([]netlink.Addr, error) { return nil, nil }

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

	err := ks.Close(context.Background(), slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "firewall") {
		t.Fatalf("Close = %v; it must report the firewall's failure", err)
	}
	if errors.Is(err, errNetworkOpen) {
		t.Errorf("Close reports an open network although the routing is in place: %v", err)
	}
	if !errors.Is(err, errNoFirewall) {
		t.Errorf("Close does not say that only the routing holds: %v", err)
	}
	if p := netcfg.Check(nl, netcfg.Inbound{}); len(p) > 0 {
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
	if err := ks.Close(context.Background(), slog.New(slog.DiscardHandler)); !errors.Is(err, errNetworkOpen) {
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
	err = ks.Close(context.Background(), slog.New(slog.DiscardHandler))
	if err == nil || errors.Is(err, errNetworkOpen) || errors.Is(err, errNoFirewall) {
		t.Errorf("Close = %v; want an error, but the firewall is there", err)
	}
}

// egressNFT is a kernel that cannot load table inet piavpn but, unless
// unsupported, can load the egress filter, whose listing is live.
type egressNFT struct {
	calls       *[]string
	unsupported bool
	applyErr    error
	live        string
}

func (n *egressNFT) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	call := strings.Join(args, " ")
	egress := strings.Contains(stdin, "table netdev piavpn_egress") || strings.HasSuffix(call, "netdev piavpn_egress")
	*n.calls = append(*n.calls, map[bool]string{true: "egress ", false: "inet "}[egress]+call)
	switch {
	case !egress:
		return nil, errors.New("Error: Could not process rule: Operation not supported")
	case n.unsupported:
		return nil, errors.New("Error: Could not process rule: No such file or directory")
	case call == "-c -f -":
		return nil, nil
	case call == "-f -":
		return nil, n.applyErr
	}
	return []byte(n.live), nil
}

func liveEgressListing(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../internal/firewall/testdata/egress-live.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The egress filter goes in with the two layers, and its failure is reported
// like theirs, without calling the network open: the routing holds here.
func TestCloseInstallsTheEgressFilter(t *testing.T) {
	var calls []string
	nft := &egressNFT{calls: &calls, live: liveEgressListing(t)}
	ks := newSystemKillSwitch(nft, &recordingNetlink{calls: &calls})
	err := ks.Close(context.Background(), slog.New(slog.DiscardHandler))
	if err == nil || strings.Contains(err.Error(), "egress filter") {
		t.Errorf("err = %v; want only the firewall's", err)
	}
	if !slices.Contains(calls, "egress -f -") {
		t.Errorf("the egress filter was not applied: %q", calls)
	}

	calls = nil
	nft.applyErr = errors.New("Error: Could not process rule: Device or resource busy")
	err = ks.Close(context.Background(), slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "egress filter: applying the egress filter") || errors.Is(err, errNetworkOpen) {
		t.Errorf("err = %v; want the egress filter's failure, network not open", err)
	}

	calls = nil
	nft.unsupported = true
	err = ks.Close(context.Background(), slog.New(slog.DiscardHandler))
	if slices.Contains(calls, "egress -f -") || (err != nil && strings.Contains(err.Error(), "egress filter")) {
		t.Errorf("a kernel without the egress hook: calls %q, err %v", calls, err)
	}
}

func TestRepairEgress(t *testing.T) {
	var calls []string
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	live := liveEgressListing(t)
	nft := &egressNFT{calls: &calls, live: live}
	ks := newSystemKillSwitch(nft, &recordingNetlink{calls: &calls})

	_ = ks.repairEgress(context.Background(), log)
	if slices.Contains(calls, "egress -f -") || logs.Len() > 0 {
		t.Errorf("an intact filter was touched: %q %s", calls, logs.String())
	}
	if p := ks.Problems(context.Background(), firewall.Spec{}); slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, "egress") }) {
		t.Errorf("intact filter reported: %v", p)
	}

	nft.live = strings.Replace(live, `"policy": "drop"`, `"policy": "accept"`, 1)
	if p := ks.Problems(context.Background(), firewall.Spec{}); !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, "egress filter: chain eth0") }) {
		t.Errorf("a changed filter is not a problem: %v", p)
	}
	_ = ks.repairEgress(context.Background(), log)
	if !slices.Contains(calls, "egress -f -") || !strings.Contains(logs.String(), "egress filter drift detected") ||
		!strings.Contains(logs.String(), "restoring the egress filter failed") { // the fake still lists the changed table
		t.Errorf("a changed filter was not restored: %q %s", calls, logs.String())
	}

	calls, logs = nil, bytes.Buffer{}
	nft.live = live
	_ = ks.repairEgress(context.Background(), log)
	if slices.Contains(calls, "egress -f -") || logs.Len() > 0 {
		t.Errorf("restored filter touched again: %q %s", calls, logs.String())
	}

	calls = nil
	nft.unsupported = true
	_ = ks.repairEgress(context.Background(), log)
	if slices.Contains(calls, "egress -f -") {
		t.Errorf("tried to restore a filter this kernel cannot load: %q", calls)
	}
	if p := ks.Problems(context.Background(), firewall.Spec{}); slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, "egress") }) {
		t.Errorf("a kernel without the egress hook is reported as a problem: %v", p)
	}
}

func TestWatchRawFrames(t *testing.T) {
	var calls []string
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	live := liveEgressListing(t)
	nft := &egressNFT{calls: &calls, live: live}
	ks := newSystemKillSwitch(nft, &recordingNetlink{calls: &calls})
	counted := func(n string) string {
		return strings.Replace(live, `"raw_frames", "table": "piavpn_egress", "handle": 2, "packets": 0`,
			`"raw_frames", "table": "piavpn_egress", "handle": 2, "packets": `+n, 1)
	}

	if n := ks.watchRawFrames(context.Background(), log, 0); n != 0 || logs.Len() > 0 {
		t.Errorf("nothing dropped: %d, logged %s", n, logs.String())
	}
	nft.live = counted("3")
	if n := ks.watchRawFrames(context.Background(), log, 0); n != 3 || !strings.Contains(logs.String(), "frames=3") {
		t.Errorf("three dropped: %d, logged %s", n, logs.String())
	}
	logs.Reset()
	if n := ks.watchRawFrames(context.Background(), log, 3); n != 3 || logs.Len() > 0 {
		t.Errorf("none since: %d, logged %s", n, logs.String())
	}
	nft.live = live // reloaded: the counter starts again
	if n := ks.watchRawFrames(context.Background(), log, 3); n != 0 || logs.Len() > 0 {
		t.Errorf("after a reload: %d, logged %s", n, logs.String())
	}
	nft.unsupported = true
	if n := ks.watchRawFrames(context.Background(), log, 2); n != 2 {
		t.Errorf("unreadable: %d; want the last count", n)
	}
}

// A repair that fails is recorded for the health check, which runs in
// another process, and cleared once a round needs none (found by the
// security validation, B-004: a table piavpn cannot replace kept failing
// while health stayed green).
func TestWatchRoundRecordsFailedRepairs(t *testing.T) {
	live, err := os.ReadFile("../../internal/firewall/testdata/live-full.json")
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	ks := newSystemKillSwitch(scriptedNFT{calls: &calls, live: live}, &recordingNetlink{calls: &calls})
	ks.repairFile = filepath.Join(t.TempDir(), "run", "repair-failed")
	ctx := context.Background()

	// Nothing was applied, so the live table is drift; every apply fails.
	ks.watchRound(ctx, log, 0)
	if !strings.Contains(logs.String(), "restoring the firewall failed") {
		t.Fatalf("the failed repair was not logged: %s", logs.String())
	}
	data, err := os.ReadFile(ks.repairFile)
	if err != nil || !strings.Contains(string(data), "firewall: applying firewall") {
		t.Fatalf("repair file = %q, %v", data, err)
	}
	if p := ks.Problems(ctx, firewall.Spec{}); !slices.ContainsFunc(p, func(s string) bool {
		return strings.HasPrefix(s, "the watchdog cannot restore the kill switch: firewall:")
	}) {
		t.Errorf("Problems = %v, want the failed repair", p)
	}

	ks.recordRepairs(log, nil)
	if _, err := os.Stat(ks.repairFile); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the repair file was not removed: %v", err)
	}
	if p := ks.repairProblem(); p != "" {
		t.Errorf("repairProblem = %q after a clean round", p)
	}
	ks.recordRepairs(log, nil) // already gone: no warning
	if strings.Contains(logs.String(), "could not remove") {
		t.Errorf("removing a missing file warned: %s", logs.String())
	}
}

func TestRepairProblemIsShortened(t *testing.T) {
	ks := newSystemKillSwitch(scriptedNFT{calls: new([]string)}, &recordingNetlink{calls: new([]string)})
	ks.repairFile = filepath.Join(t.TempDir(), "repair-failed")
	ks.recordRepairs(slog.New(slog.DiscardHandler), []error{errors.New(strings.Repeat("x", 2000)), errors.New("second")})
	p := ks.repairProblem()
	if len(p) > 600 || !strings.HasSuffix(p, "...") || strings.Contains(p, "\n") {
		t.Errorf("repairProblem = %d bytes: %q", len(p), p[:min(len(p), 80)])
	}
}

// Apply opens the routing for the inbound ports, once, and Close takes it
// away again: until the configuration is read nothing is open to the LAN.
func TestApplyOpensTheInboundRouting(t *testing.T) {
	var calls []string
	nl := &recordingNetlink{calls: &calls}
	ks := newSystemKillSwitch(scriptedNFT{calls: &calls}, nl)
	ctx := context.Background()
	spec := firewall.Spec{InboundPorts: []uint16{8080}, WebUISources: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	opened := inboundOf(spec)

	_ = ks.Close(ctx, slog.New(slog.DiscardHandler))
	if p := netcfg.Check(nl, netcfg.Inbound{}); len(p) > 0 {
		t.Errorf("closed: %v", p)
	}
	_ = ks.Apply(ctx, spec) // this nft fails; the routing is there all the same
	if p := netcfg.Check(nl, opened); len(p) > 0 {
		t.Errorf("opened: %v", p)
	}
	if p := ks.Problems(ctx, spec); slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, "routing rule") }) {
		t.Errorf("Problems reports the routing: %v", p)
	}
	if p := ks.Problems(ctx, firewall.Spec{}); !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, "priority 110") }) {
		t.Errorf("Problems = %v, want the rule nothing asked for", p)
	}

	calls = nil
	_ = ks.Apply(ctx, spec)
	if slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "netlink") }) {
		t.Errorf("the same ports again changed the routing: %v", calls)
	}

	nl.fail = true
	spec.InboundPorts = []uint16{8080, 9117}
	if err := ks.Apply(ctx, spec); err == nil || !strings.Contains(err.Error(), "routing for the inbound ports") {
		t.Errorf("Apply = %v, want the routing's failure", err)
	}
	nl.fail = false
	_ = ks.Apply(ctx, spec)
	if !slices.ContainsFunc(nl.rules, func(r netlink.Rule) bool { return r.Sport != nil && r.Sport.Start == 9117 }) {
		t.Errorf("a failed change was not tried again: %v", nl.rules)
	}
}

// loggedCalls is a log handler that puts each message in calls, so that a
// test sees when it was written.
type loggedCalls struct {
	slog.Handler
	calls *[]string
}

func (l loggedCalls) Handle(_ context.Context, r slog.Record) error {
	*l.calls = append(*l.calls, "log "+r.Message)
	return nil
}

// Traffic is held in from the moment the routing is there. The log says when
// that was, before nft (the slow part) starts, and not if it failed.
func TestCloseLogsWhenTheRoutingIsIn(t *testing.T) {
	const line = "log routing installed: nothing can reach the internet"
	for _, fails := range []bool{false, true} {
		var calls []string
		log := slog.New(loggedCalls{slog.NewTextHandler(io.Discard, nil), &calls})
		ks := newSystemKillSwitch(scriptedNFT{calls: &calls}, &recordingNetlink{calls: &calls, fail: fails})
		_ = ks.Close(context.Background(), log)
		logged := slices.Index(calls, line)
		firstNFT := slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, "nft") })
		if fails && logged >= 0 {
			t.Errorf("logged although the routing failed: %v", calls)
		}
		if !fails && (logged < 0 || logged > firstNFT) {
			t.Errorf("not logged before nft started: %v", calls)
		}
	}
}
