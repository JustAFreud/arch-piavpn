package netcfg

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	rawnl "github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// fakeNetlink keeps rules and routes in memory.
type fakeNetlink struct {
	rules     []netlink.Rule
	routes    []netlink.Route
	failAdd   error
	failList  error
	failRoute error
	failDel   error
	wgIndex   int // wg0's index; 0: no wg0
	addrs     []netlink.Addr
	failAddr  error
}

func (f *fakeNetlink) AddrList(netlink.Link, int) ([]netlink.Addr, error) {
	return f.addrs, f.failAddr
}

func (f *fakeNetlink) RuleList(int) ([]netlink.Rule, error) {
	return append([]netlink.Rule(nil), f.rules...), f.failList
}

func (f *fakeNetlink) RuleAdd(r *netlink.Rule) error {
	if f.failAdd != nil {
		return f.failAdd
	}
	f.rules = append(f.rules, *r)
	return nil
}

// RuleDel deletes the first rule matching the attributes given, like the
// kernel: the priority, and the table and goto target when set.
func (f *fakeNetlink) RuleDel(r *netlink.Rule) error {
	if f.failDel != nil {
		return f.failDel
	}
	for i, k := range f.rules {
		if k.Priority == r.Priority && (r.Table == 0 || k.Table == r.Table) && (r.Goto <= 0 || k.Goto == r.Goto) {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			return nil
		}
	}
	return unix.ENOENT
}

func (f *fakeNetlink) RouteListFiltered(_ int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
	var out []netlink.Route
	for _, r := range f.routes {
		if r.Table == filter.Table {
			out = append(out, r)
		}
	}
	return out, f.failRoute
}

func sameRoute(a, b netlink.Route) bool {
	return a.Table == b.Table && a.Priority == b.Priority && a.Type == b.Type && a.LinkIndex == b.LinkIndex && prefixLen(a) == prefixLen(b) &&
		(a.Dst == nil) == (b.Dst == nil) && (a.Dst == nil || a.Dst.String() == b.Dst.String())
}

// RouteReplace replaces the route with the same table, destination, metric
// and type, or adds it.
func (f *fakeNetlink) RouteReplace(r *netlink.Route) error {
	if f.failRoute != nil {
		return f.failRoute
	}
	for i, k := range f.routes {
		if sameRoute(k, *r) {
			f.routes[i] = *r
			return nil
		}
	}
	f.routes = append(f.routes, *r)
	return nil
}

func (f *fakeNetlink) RouteDel(r *netlink.Route) error {
	for i, k := range f.routes {
		if sameRoute(k, *r) {
			f.routes = append(f.routes[:i], f.routes[i+1:]...)
			return nil
		}
	}
	return unix.ESRCH
}

// LinkByName knows wg0 when wgIndex is set.
func (f *fakeNetlink) LinkByName(name string) (netlink.Link, error) {
	if name == Interface && f.wgIndex > 0 {
		return &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: name, Index: f.wgIndex}}, nil
	}
	return nil, netlink.LinkNotFoundError{}
}

// kernelDefaults are the rules every namespace starts with.
func kernelDefaults() []netlink.Rule {
	mk := func(prio, table int) netlink.Rule {
		r := netlink.NewRule()
		r.Priority, r.Table, r.SuppressPrefixlen = prio, table, -1
		return *r
	}
	return []netlink.Rule{mk(0, unix.RT_TABLE_LOCAL), mk(32766, unix.RT_TABLE_MAIN), mk(32767, unix.RT_TABLE_DEFAULT)}
}

func TestEnsureOnAFreshNamespace(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults()}
	if p := Check(nl, Inbound{}); len(p) != len(baseRules)+1 {
		t.Errorf("fresh namespace: %d problems, want %d (all rules and the route): %v", len(p), len(baseRules)+1, p)
	}
	if err := Ensure(nl, Inbound{}); err != nil {
		t.Fatal(err)
	}
	if p := Check(nl, Inbound{}); len(p) != 0 {
		t.Errorf("after Ensure: %v", p)
	}
	if len(nl.rules) != 3+len(baseRules) {
		t.Errorf("got %d rules, want the kernel's 3 plus ours", len(nl.rules))
	}
	if err := Ensure(nl, Inbound{}); err != nil || len(nl.rules) != 3+len(baseRules) {
		t.Errorf("second Ensure changed things: err=%v rules=%d", err, len(nl.rules))
	}
}

func TestEnsureReplacesWrongRules(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults()}
	if err := Ensure(nl, Inbound{}); err != nil {
		t.Fatal(err)
	}
	// Tamper: the catch-all rule now sends everything to main, and an extra
	// copy of a rule appears.
	for i := range nl.rules {
		if nl.rules[i].Priority == 32765 {
			nl.rules[i].Table = unix.RT_TABLE_MAIN
		}
	}
	nl.rules = append(nl.rules, *baseRules[0].netlink())
	p := Check(nl, Inbound{})
	if !strings.Contains(strings.Join(p, "\n"), "unexpected routing rule at priority 32765") {
		t.Errorf("changed rule not reported: %v", p)
	}
	if err := Ensure(nl, Inbound{}); err != nil {
		t.Fatal(err)
	}
	if p := Check(nl, Inbound{}); len(p) != 0 {
		t.Errorf("after Ensure: %v", p)
	}
	if len(nl.rules) != 3+len(baseRules) {
		t.Errorf("duplicate not removed: %d rules", len(nl.rules))
	}
}

func TestCheckReportsMissingUnreachableRoute(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults()}
	if err := Ensure(nl, Inbound{}); err != nil {
		t.Fatal(err)
	}
	nl.routes = nil
	if p := Check(nl, Inbound{}); len(p) != 1 || !strings.Contains(p[0], "no unreachable default") {
		t.Errorf("got %v", p)
	}
}

func TestErrorsAreReported(t *testing.T) {
	denied := errors.New("permission denied")
	tampered := func() []netlink.Rule {
		r := kernelDefaults()
		bad := netlink.NewRule()
		bad.Priority, bad.Table = 100, unix.RT_TABLE_MAIN
		return append(r, *bad)
	}
	tests := []struct {
		name string
		nl   *fakeNetlink
		want string
	}{
		{"add fails", &fakeNetlink{failAdd: denied}, "adding rule 100"},
		{"list fails", &fakeNetlink{failList: denied}, "listing routing rules"},
		{"route fails", &fakeNetlink{failRoute: denied}, "unreachable default"},
		{"delete fails", &fakeNetlink{rules: tampered(), failDel: denied}, "clearing routing rules at priority 100"},
	}
	for _, tt := range tests {
		if err := Ensure(tt.nl, Inbound{}); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: Ensure err = %v, want %q", tt.name, err, tt.want)
		}
	}
	if p := Check(&fakeNetlink{failList: denied}, Inbound{}); len(p) != 1 || !strings.Contains(p[0], "cannot list routing rules") {
		t.Errorf("Check with list failure: %v", p)
	}
	nl := &fakeNetlink{rules: kernelDefaults()}
	if err := Ensure(nl, Inbound{}); err != nil {
		t.Fatal(err)
	}
	nl.failRoute = denied
	if p := Check(nl, Inbound{}); len(p) != 1 || !strings.Contains(p[0], "cannot list the tunnel table") {
		t.Errorf("Check with route failure: %v", p)
	}
}

// A rule at a priority piavpn does not use (here, the main table before the
// tunnel catch-all) would route around the tunnel; it must be found and removed.
func TestForeignRulesAreRemoved(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults()}
	if err := Ensure(nl, Inbound{}); err != nil {
		t.Fatal(err)
	}
	for _, prio := range []int{50, 32000, 32000} {
		rogue := netlink.NewRule()
		rogue.Priority, rogue.Table = prio, unix.RT_TABLE_MAIN
		nl.rules = append(nl.rules, *rogue)
	}
	p := Check(nl, Inbound{})
	if len(p) != 2 || !strings.Contains(p[0], "priority 50") || !strings.Contains(p[1], "priority 32000") {
		t.Errorf("Check = %v, want one problem each for priorities 50 and 32000", p)
	}
	if err := Ensure(nl, Inbound{}); err != nil {
		t.Fatal(err)
	}
	if p := Check(nl, Inbound{}); len(p) != 0 {
		t.Errorf("after Ensure: %v", p)
	}
	if len(nl.rules) != len(kernelDefaults())+len(baseRules) {
		t.Errorf("%d rules left, want only the kernel's and ours: %v", len(nl.rules), nl.rules)
	}
}

// baseRules and routes that unmarked traffic could take around the tunnel table
// are reported and removed; the kernel's and Docker's are not (the kernel
// tests in integration_test.go check the same on a real kernel).
func TestStrayRulesAndRoutesAreRemoved(t *testing.T) {
	_, all, _ := net.ParseCIDR("0.0.0.0/0")
	_, google, _ := net.ParseCIDR("8.8.8.0/24")
	_, docker, _ := net.ParseCIDR("172.17.0.0/16")
	_, lo, _ := net.ParseCIDR("127.0.0.0/8")
	_, dns, _ := net.ParseCIDR("8.8.8.8/32")
	_, half, _ := net.ParseCIDR("0.0.0.0/1")
	gw := net.ParseIP("172.17.0.1")
	eth0, _ := netlink.ParseAddr("172.17.0.2/16")
	eth0.LinkIndex = 3
	expected := []netlink.Route{
		{Table: unix.RT_TABLE_MAIN, Dst: all, Gw: gw, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_UNIVERSE},                                    // Docker's default
		{Table: unix.RT_TABLE_MAIN, Dst: docker, LinkIndex: 3, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK, Protocol: unix.RTPROT_KERNEL}, // Docker's network
		{Table: unix.RT_TABLE_LOCAL, Dst: lo, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST},                                                  // the kernel's
		{Table: TunnelTable, Dst: all, LinkIndex: 7, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK},                                         // the tunnel's
		{Table: TunnelTable, Dst: all, Type: unix.RTN_UNREACHABLE, Priority: unreachableMetric},                                                 // ours
	}
	stray := []netlink.Route{
		{Table: unix.RT_TABLE_LOCAL, Dst: google, Gw: gw, Type: unix.RTN_UNICAST},
		{Table: unix.RT_TABLE_MAIN, Dst: google, Gw: gw, Type: unix.RTN_UNICAST},
		// On link, no gateway: with a neighbour entry for the gateway's
		// MAC, these reach the internet too.
		{Table: unix.RT_TABLE_MAIN, Dst: dns, LinkIndex: 3, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK},
		{Table: unix.RT_TABLE_MAIN, Dst: half, LinkIndex: 3, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK},
		// "proto kernel" can be given by hand; no address has this prefix.
		{Table: unix.RT_TABLE_MAIN, Dst: google, LinkIndex: 3, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK, Protocol: unix.RTPROT_KERNEL},
		// Docker's prefix, but on a link without that address.
		{Table: unix.RT_TABLE_MAIN, Dst: docker, LinkIndex: 4, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK, Protocol: unix.RTPROT_KERNEL},
		{Table: TunnelTable, Dst: all, Gw: gw, Type: unix.RTN_UNICAST, Priority: 1},
		{Table: TunnelTable, Dst: all, Type: unix.RTN_THROW, Priority: 2},
	}
	rogue := netlink.NewRule()
	rogue.Priority, rogue.Table = 0, unix.RT_TABLE_MAIN

	nl := &fakeNetlink{rules: kernelDefaults(), wgIndex: 7, addrs: []netlink.Addr{*eth0}}
	if err := Ensure(nl, Inbound{}); err != nil {
		t.Fatal(err)
	}
	nl.routes = append(append([]netlink.Route(nil), expected...), stray...)
	nl.rules = append(nl.rules, *rogue)
	if p := Check(nl, Inbound{}); len(p) != len(stray)+1 {
		t.Errorf("Check = %d problems, want %d: %v", len(p), len(stray)+1, p)
	}
	if err := Ensure(nl, Inbound{}); err != nil {
		t.Fatal(err)
	}
	if p := Check(nl, Inbound{}); len(p) != 0 {
		t.Errorf("after Ensure: %v", p)
	}
	if len(nl.routes) != len(expected) {
		t.Errorf("routes left: %v, want only the expected ones", nl.routes)
	}
	if !slices.ContainsFunc(nl.rules, func(r netlink.Rule) bool { return r.Priority == 0 && r.Table == unix.RT_TABLE_LOCAL }) {
		t.Errorf("the kernel's local rule was removed: %v", nl.rules)
	}

	// Without wg0, a route out of its old index is not the tunnel's.
	nl.wgIndex = 0
	if p := Check(nl, Inbound{}); len(p) != 1 {
		t.Errorf("without wg0: %v, want the old tunnel route reported", p)
	}
}

// A rule at one of piavpn's priorities that looks right but does not look
// up its table (nop), or that discards the tunnel route (suppress_ifgroup:
// wg0 is in group 0), lets traffic fall through to the main table.
func TestRuleActionsAndSuppressorsAreChecked(t *testing.T) {
	tampers := map[string]func(*netlink.Rule){
		"nop":                func(r *netlink.Rule) { r.Type = unix.FR_ACT_NOP },
		"goto action":        func(r *netlink.Rule) { r.Type = unix.FR_ACT_GOTO },
		"unspecified action": func(r *netlink.Rule) { r.Type = 0 },
		"suppress_ifgroup 0": func(r *netlink.Rule) { r.SuppressIfgroup = 0 },
	}
	for name, tamper := range tampers {
		t.Run(name, func(t *testing.T) {
			nl := &fakeNetlink{rules: kernelDefaults()}
			if err := Ensure(nl, Inbound{}); err != nil {
				t.Fatal(err)
			}
			for i := range nl.rules {
				if nl.rules[i].Priority == 32765 {
					tamper(&nl.rules[i])
				}
			}
			if p := Check(nl, Inbound{}); !strings.Contains(strings.Join(p, "\n"), "unexpected routing rule at priority 32765") {
				t.Errorf("not reported: %v", p)
			}
			if err := Ensure(nl, Inbound{}); err != nil {
				t.Fatal(err)
			}
			if p := Check(nl, Inbound{}); len(p) != 0 {
				t.Errorf("after Ensure: %v", p)
			}
		})
	}
}

func TestAddressListingFails(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults(), failAddr: errors.New("netlink: busy")}
	if err := Ensure(nl, Inbound{}); err == nil || !strings.Contains(err.Error(), "listing addresses") {
		t.Errorf("Ensure err = %v", err)
	}
}

func TestStrayRoutesListingFails(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults()}
	if err := Ensure(nl, Inbound{}); err != nil {
		t.Fatal(err)
	}
	nl.failRoute = errors.New("netlink: busy")
	if err := removeStrays(nl, nil); err == nil {
		t.Error("removeStrays ignored the error")
	}
	if p := strayProblems(nl, nil); len(p) != 1 {
		t.Errorf("strayProblems = %v", p)
	}
}

// ruleMessage builds a raw rule message as the kernel dumps it: the header,
// then the priority attribute unless prio is negative.
func ruleMessage(action uint8, prio int) []byte {
	h := rawnl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET, Type: action}}
	m := append([]byte(nil), h.Serialize()...)
	if prio >= 0 {
		b := make([]byte, 4)
		rawnl.NativeEndian().PutUint32(b, uint32(prio)) //nolint:gosec // a test priority
		m = append(m, rawnl.NewRtAttr(rawnl.FRA_PRIORITY, b).Serialize()...)
	}
	return m
}

func TestParseRuleActions(t *testing.T) {
	got, err := parseRuleActions([][]byte{
		ruleMessage(unix.FR_ACT_TO_TBL, -1), // the local rule: no priority attribute
		ruleMessage(unix.FR_ACT_NOP, 32765),
	})
	want := []ruleAction{{0, unix.FR_ACT_TO_TBL}, {32765, unix.FR_ACT_NOP}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("parseRuleActions = %v, %v; want %v", got, err, want)
	}
	if _, err := parseRuleActions([][]byte{{1, 2}}); err == nil {
		t.Error("a short message was accepted")
	}
	bad := append(ruleMessage(unix.FR_ACT_TO_TBL, -1), 0xff, 0xff, 0, 0, 0) // an attribute longer than the message
	if _, err := parseRuleActions([][]byte{bad}); err == nil {
		t.Error("a malformed attribute was accepted")
	}
}

func TestWithActions(t *testing.T) {
	rules := func() []netlink.Rule {
		a, b := netlink.NewRule(), netlink.NewRule()
		a.Priority, b.Priority = 0, 32765
		return []netlink.Rule{*a, *b}
	}
	r := rules()
	if !withActions(r, []ruleAction{{0, 1}, {32765, 3}}) || r[0].Type != 1 || r[1].Type != 3 {
		t.Errorf("matching dumps: %v", r)
	}
	for name, actions := range map[string][]ruleAction{
		"a rule added in between":    {{0, 1}, {100, 1}, {32765, 1}},
		"a rule replaced in between": {{0, 1}, {32764, 1}},
	} {
		r := rules()
		if withActions(r, actions) || r[0].Type != 0 || r[1].Type != 0 {
			t.Errorf("%s: accepted, or the rules changed: %v", name, r)
		}
	}
}

func TestListRulesWithActions(t *testing.T) {
	local := netlink.NewRule()
	local.Priority, local.Table = 0, unix.RT_TABLE_LOCAL
	list := func(int) ([]netlink.Rule, error) { return []netlink.Rule{*local}, nil }
	dump := func(msgs ...[]byte) func(int) ([][]byte, error) {
		return func(int) ([][]byte, error) { return msgs, nil }
	}
	failed := errors.New("netlink: busy")

	got, err := listRulesWithActions(unix.AF_INET, list, dump(ruleMessage(unix.FR_ACT_TO_TBL, -1)))
	if err != nil || len(got) != 1 || got[0].Type != unix.FR_ACT_TO_TBL {
		t.Errorf("got %v, %v", got, err)
	}
	if _, err := listRulesWithActions(unix.AF_INET, func(int) ([]netlink.Rule, error) { return nil, failed }, dump()); !errors.Is(err, failed) {
		t.Errorf("list error: %v", err)
	}
	if _, err := listRulesWithActions(unix.AF_INET, list, func(int) ([][]byte, error) { return nil, failed }); !errors.Is(err, failed) {
		t.Errorf("dump error: %v", err)
	}
	if _, err := listRulesWithActions(unix.AF_INET, list, dump([]byte{1})); err == nil {
		t.Error("a malformed dump was accepted")
	}
	// The second dump never matches the first: the rules keep changing.
	changing := dump(ruleMessage(unix.FR_ACT_TO_TBL, -1), ruleMessage(unix.FR_ACT_NOP, 200))
	if _, err := listRulesWithActions(unix.AF_INET, list, changing); err == nil || !strings.Contains(err.Error(), "kept changing") {
		t.Errorf("changing rules: %v", err)
	}
}

// lan is an inbound configuration with two ports and two networks.
var lan = Inbound{
	Ports:   []uint16{8080, 9117},
	Sources: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("10.0.0.0/8")},
}

// The rules at 110 follow what is open: one for each port and network, and
// none when nothing is.
func TestInboundRulesFollowTheConfiguration(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults()}
	for _, step := range []struct {
		name string
		in   Inbound
		want int
	}{{"closed", Inbound{}, 0}, {"open", lan, 4}, {"again", lan, 4}, {"one port", Inbound{Ports: lan.Ports[:1], Sources: lan.Sources}, 2}, {"closed again", Inbound{}, 0}} {
		if err := Ensure(nl, step.in); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if p := Check(nl, step.in); len(p) != 0 {
			t.Errorf("%s: after Ensure: %v", step.name, p)
		}
		at110 := existingAt(nl.rules, inboundPriority)
		if len(at110) != step.want {
			t.Errorf("%s: %d rules at 110, want %d", step.name, len(at110), step.want)
		}
		for _, r := range at110 {
			if r.Sport == nil || r.Dst == nil || r.Mark == 0 {
				t.Errorf("%s: a rule at 110 takes more than one port's replies to one network: %+v", step.name, r)
			}
		}
	}
	if p := Check(nl, lan); len(p) != 4 || !strings.Contains(p[0], "is missing") {
		t.Errorf("four missing rules: %v", p)
	}
}

// 0.0.0.0/0 is no selector in the kernel, and must not look like drift.
func TestInboundFromAnywhere(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults()}
	in := Inbound{Ports: []uint16{8080}, Sources: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	if err := Ensure(nl, in); err != nil {
		t.Fatal(err)
	}
	if r := existingAt(nl.rules, inboundPriority); len(r) != 1 || r[0].Dst != nil || r[0].Sport == nil {
		t.Errorf("rules at 110: %+v", r)
	}
	if p := Check(nl, in); len(p) != 0 {
		t.Errorf("reported: %v", p)
	}
}

// Every selector of a rule is compared: a rule at 110 that lost one, or got
// another, is reported and replaced.
func TestChangedSelectorsAreFound(t *testing.T) {
	other := &net.IPNet{IP: net.IP{8, 0, 0, 0}, Mask: net.CIDRMask(8, 32)}
	tampers := map[string]func(*netlink.Rule){
		"no source port":     func(r *netlink.Rule) { r.Sport = nil },
		"another port":       func(r *netlink.Rule) { r.Sport = netlink.NewRulePortRange(443, 443) },
		"a range of ports":   func(r *netlink.Rule) { r.Sport = netlink.NewRulePortRange(1, 65535) },
		"no network":         func(r *netlink.Rule) { r.Dst = nil },
		"another network":    func(r *netlink.Rule) { r.Dst = other },
		"a source":           func(r *netlink.Rule) { r.Src = other },
		"a destination port": func(r *netlink.Rule) { r.Dport = netlink.NewRulePortRange(443, 443) },
		"a protocol":         func(r *netlink.Rule) { r.IPProto = unix.IPPROTO_UDP },
		"a user":             func(r *netlink.Rule) { r.UIDRange = netlink.NewRuleUIDRange(0, 0) },
		"a type of service":  func(r *netlink.Rule) { r.Tos = 8 },
	}
	for name, tamper := range tampers {
		t.Run(name, func(t *testing.T) {
			nl := &fakeNetlink{rules: kernelDefaults()}
			if err := Ensure(nl, lan); err != nil {
				t.Fatal(err)
			}
			tamper(&nl.rules[slices.IndexFunc(nl.rules, func(r netlink.Rule) bool { return r.Priority == inboundPriority })])
			if p := strings.Join(Check(nl, lan), "\n"); !strings.Contains(p, "routing rule 110 is missing") || !strings.Contains(p, "unexpected routing rule at priority 110") {
				t.Errorf("not reported: %q", p)
			}
			if err := Ensure(nl, lan); err != nil {
				t.Fatal(err)
			}
			if p := Check(nl, lan); len(p) != 0 || len(existingAt(nl.rules, inboundPriority)) != 4 {
				t.Errorf("after Ensure: %v, rules %v", p, nl.rules)
			}
		})
	}
}
