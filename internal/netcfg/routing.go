package netcfg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"

	"github.com/vishvananda/netlink"
	rawnl "github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/JustAFreud/arch-piavpn/internal/firewall"
)

// TunnelTable is the routing table whose default route is the tunnel.
const TunnelTable = 51820

// unreachableMetric puts the unreachable default behind the tunnel's own
// default route (metric 0), so it applies only when the tunnel route is gone.
const unreachableMetric = 4096

// Rule is one policy routing rule piavpn requires.
type Rule struct {
	Priority          int
	Mark              uint32 // match this socket mark (0: any)
	Invert            bool   // match packets WITHOUT Mark
	Table             int
	SuppressPrefixLen int          // -1: off; 0: ignore default routes in Table
	SourcePort        uint16       // match packets sent from this port (0: any)
	To                netip.Prefix // match packets to this network (zero: any)
	Why               string
}

// Inbound is what the LAN may connect to: TCP ports, and the networks it may
// connect from. The zero value is nothing.
type Inbound struct {
	Ports   []uint16
	Sources []netip.Prefix
}

// Equal reports whether in and o open the same.
func (in Inbound) Equal(o Inbound) bool {
	return slices.Equal(in.Ports, o.Ports) && slices.Equal(in.Sources, o.Sources)
}

// inboundPriority holds one rule for each inbound port and network.
const inboundPriority = 110

// rulesFor lists every rule required while in is open.
//
// The rules at 110 send replies on inbound connections (the WebUI's) back to
// the LAN, past the tunnel table. A socket accepted from the LAN keeps the
// mark for as long as it lives, and its program can disconnect it and connect
// it elsewhere. The firewall drops that; these rules hold on their own if it
// is ever missing: only what is sent from an inbound port, to a network that
// may use it, is routed past the tunnel. They do not name the protocol: only
// TCP sockets ever get the mark.
func rulesFor(in Inbound) []Rule {
	rules := slices.Clone(baseRules)
	for _, port := range in.Ports {
		for _, to := range in.Sources {
			rules = append(rules, Rule{Priority: inboundPriority, Mark: firewall.MarkWebUI, Table: unix.RT_TABLE_MAIN,
				SuppressPrefixLen: -1, SourcePort: port, To: to,
				Why: fmt.Sprintf("replies from port %d go back to %s, not into the tunnel", port, to)})
		}
	}
	return rules
}

// rulePriorities are the priorities piavpn's rules use, in order.
func rulePriorities() []int {
	ps := []int{inboundPriority}
	for _, r := range baseRules {
		ps = append(ps, r.Priority)
	}
	slices.Sort(ps)
	return ps
}

// baseRules are the rules required in every state. Rules are checked in priority order; lower numbers first. The kernel's own
// rules (local 0, main 32766, default 32767) stay as they are.
//
// Rule 32764 gives unmarked traffic the Docker network's own route. The
// kernel's reverse-path filter needs it: it checks the sender of every
// incoming packet, ARP included, with an unmarked lookup, and without a route
// back to the Docker network the host could not even find the container's
// address. The cost is that, with the firewall removed, the Docker host is
// reachable; the internet still is not.
var baseRules = []Rule{
	{Priority: 100, Mark: firewall.MarkBootstrap, Table: unix.RT_TABLE_MAIN, SuppressPrefixLen: -1,
		Why: "piavpn's bootstrap calls use the normal route while the tunnel is down"},
	{Priority: 32764, Table: unix.RT_TABLE_MAIN, SuppressPrefixLen: 0,
		Why: "local and Docker network routes, but never the main default route"},
	{Priority: 32765, Mark: firewall.MarkWireGuard, Invert: true, Table: TunnelTable, SuppressPrefixLen: -1,
		Why: "everything except WireGuard's own packets goes to the tunnel table"},
}

// Netlink is the part of the netlink API used here, so tests can fake it.
type Netlink interface {
	RuleList(family int) ([]netlink.Rule, error)
	RuleAdd(rule *netlink.Rule) error
	RuleDel(rule *netlink.Rule) error
	RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error)
	RouteReplace(route *netlink.Route) error
	RouteDel(route *netlink.Route) error
	LinkByName(name string) (netlink.Link, error)
	AddrList(link netlink.Link, family int) ([]netlink.Addr, error)
}

// SystemNetlink uses the current network namespace.
type SystemNetlink struct{}

// RuleList implements Netlink. Each rule's Type is its action (to table,
// goto, nop, ...): the netlink library leaves it out, and a rule that looks
// right but does nothing (nop) would send traffic on to the main table. The
// actions come from a second dump; if the rules change in between, both are
// read again.
func (SystemNetlink) RuleList(family int) ([]netlink.Rule, error) {
	return listRulesWithActions(family, netlink.RuleList, dumpRules)
}

// listRulesWithActions is RuleList with the two dumps passed in, for tests.
func listRulesWithActions(family int, list func(int) ([]netlink.Rule, error), dump func(int) ([][]byte, error)) ([]netlink.Rule, error) {
	for range 3 {
		rules, err := list(family)
		if err != nil {
			return nil, err
		}
		msgs, err := dump(family)
		if err != nil {
			return nil, err
		}
		actions, err := parseRuleActions(msgs)
		if err != nil {
			return nil, err
		}
		if withActions(rules, actions) {
			return rules, nil
		}
	}
	return nil, errors.New("the routing rules kept changing while being listed")
}

// ruleAction is one rule's priority and action, from a raw dump.
type ruleAction struct {
	priority int
	action   uint8
}

// dumpRules returns the kernel's raw rule messages, in its order (the order
// netlink.RuleList returns them in).
func dumpRules(family int) ([][]byte, error) {
	req := rawnl.NewNetlinkRequest(unix.RTM_GETRULE, unix.NLM_F_DUMP)
	req.AddData(&rawnl.RtMsg{RtMsg: unix.RtMsg{Family: uint8(family)}}) //nolint:gosec // an address family: AF_INET
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWRULE)
	if err != nil {
		return nil, fmt.Errorf("listing routing rule actions: %w", err)
	}
	return msgs, nil
}

// parseRuleActions reads each raw rule message's priority (0 when absent,
// as for the kernel's local rule) and action. A rule message starts with a
// header laid out like rtmsg, whose type field is the action.
func parseRuleActions(msgs [][]byte) ([]ruleAction, error) {
	out := make([]ruleAction, 0, len(msgs))
	for _, m := range msgs {
		if len(m) < unix.SizeofRtMsg {
			return nil, errors.New("listing routing rule actions: a short message")
		}
		h := rawnl.DeserializeRtMsg(m)
		attrs, err := rawnl.ParseRouteAttr(m[h.Len():])
		if err != nil {
			return nil, fmt.Errorf("listing routing rule actions: %w", err)
		}
		a := ruleAction{action: h.Type}
		for _, at := range attrs {
			if at.Attr.Type == rawnl.FRA_PRIORITY && len(at.Value) >= 4 {
				a.priority = int(rawnl.NativeEndian().Uint32(at.Value[:4]))
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// withActions sets each rule's Type to its action, and reports whether the
// two lists describe the same rules (same length, same priorities in the
// same order); if not, the rules changed between the two dumps.
func withActions(rules []netlink.Rule, actions []ruleAction) bool {
	if len(actions) != len(rules) {
		return false
	}
	for i := range rules {
		if rules[i].Priority != actions[i].priority {
			return false
		}
	}
	for i := range rules {
		rules[i].Type = actions[i].action
	}
	return true
}

// RuleAdd implements Netlink.
func (SystemNetlink) RuleAdd(r *netlink.Rule) error { return netlink.RuleAdd(r) }

// RuleDel implements Netlink.
func (SystemNetlink) RuleDel(r *netlink.Rule) error { return netlink.RuleDel(r) }

// RouteListFiltered implements Netlink.
func (SystemNetlink) RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	return netlink.RouteListFiltered(family, filter, mask)
}

// RouteReplace implements Netlink.
func (SystemNetlink) RouteReplace(r *netlink.Route) error { return netlink.RouteReplace(r) }

// RouteDel implements Netlink.
func (SystemNetlink) RouteDel(r *netlink.Route) error { return netlink.RouteDel(r) }

// LinkByName implements Netlink.
func (SystemNetlink) LinkByName(name string) (netlink.Link, error) { return netlink.LinkByName(name) }

// AddrList implements Netlink.
func (SystemNetlink) AddrList(link netlink.Link, family int) ([]netlink.Addr, error) {
	return netlink.AddrList(link, family)
}

func (r Rule) netlink() *netlink.Rule {
	n := netlink.NewRule()
	n.Family = unix.AF_INET
	n.Priority = r.Priority
	n.Table = r.Table
	n.Invert = r.Invert
	n.SuppressPrefixlen = r.SuppressPrefixLen
	n.Type = rawnl.FR_ACT_TO_TBL
	if r.Mark != 0 {
		n.Mark = r.Mark
		mask := uint32(0xffffffff)
		n.Mask = &mask
	}
	if r.SourcePort != 0 {
		n.Sport = netlink.NewRulePortRange(r.SourcePort, r.SourcePort)
	}
	n.Dst = r.dst()
	return n
}

// dst is To as netlink has it: nil for any address, 0.0.0.0/0 included.
func (r Rule) dst() *net.IPNet {
	if !r.To.IsValid() || r.To.Bits() == 0 {
		return nil
	}
	return &net.IPNet{IP: r.To.Addr().AsSlice(), Mask: net.CIDRMask(r.To.Bits(), 32)}
}

// matches reports whether a kernel rule is exactly this rule. The action
// must be "look up the table": a nop would let traffic fall through to the
// main table. suppress_ifgroup must be off: it would discard the tunnel
// route (wg0 is in group 0) and fall through the same way. Every selector
// is compared: a rule at 110 without its source port or network would take
// more than it should.
func (r Rule) matches(k netlink.Rule) bool {
	mask := uint32(0)
	if k.Mask != nil {
		mask = *k.Mask
	}
	wantMask := uint32(0)
	if r.Mark != 0 {
		wantMask = 0xffffffff
	}
	return k.Type == rawnl.FR_ACT_TO_TBL && k.SuppressIfgroup < 0 &&
		k.Priority == r.Priority && k.Table == r.Table && k.Mark == r.Mark && mask == wantMask &&
		k.Invert == r.Invert && k.SuppressPrefixlen == r.SuppressPrefixLen &&
		samePort(k.Sport, r.SourcePort) && sameNet(k.Dst, r.dst()) && !hasOtherSelectors(k)
}

// hasOtherSelectors reports whether k selects by anything piavpn's rules never do.
func hasOtherSelectors(k netlink.Rule) bool {
	return k.Src != nil || k.Dport != nil || k.IPProto != 0 || k.UIDRange != nil || k.Tos != 0 ||
		k.IifName != "" || k.OifName != "" || k.Goto > 0
}

func samePort(k *netlink.RulePortRange, port uint16) bool {
	if k == nil {
		return port == 0
	}
	return port != 0 && k.Start == port && k.End == port
}

func sameNet(a, b *net.IPNet) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.String() == b.String()
}

// sameRules reports whether have is exactly want, in any order.
func sameRules(want []Rule, have []netlink.Rule) bool {
	if len(want) != len(have) {
		return false
	}
	for _, w := range want { // each is different, so each needs one of its own
		if !slices.ContainsFunc(have, w.matches) {
			return false
		}
	}
	return true
}

// atPriority is the part of rules at priority p, for either kind of rule.
func atPriority[R any](rules []R, p int, priority func(R) int) []R {
	var out []R
	for _, r := range rules {
		if priority(r) == p {
			out = append(out, r)
		}
	}
	return out
}

func requiredAt(rules []Rule, p int) []Rule {
	return atPriority(rules, p, func(r Rule) int { return r.Priority })
}

func existingAt(rules []netlink.Rule, p int) []netlink.Rule {
	return atPriority(rules, p, func(r netlink.Rule) int { return r.Priority })
}

// unreachableDefault is the permanent last resort in the tunnel table.
func unreachableDefault() *netlink.Route {
	_, all, _ := net.ParseCIDR("0.0.0.0/0") // a constant; cannot fail
	return &netlink.Route{
		Dst:      all,
		Table:    TunnelTable,
		Type:     unix.RTN_UNREACHABLE,
		Priority: unreachableMetric,
		Family:   unix.AF_INET,
	}
}

// Ensure makes the rules and the unreachable route exactly as required while
// in is open. A priority holding anything other than exactly our rules is cleared and
// rewritten: the kernel deletes the first rule matching only the attributes
// given, so deleting a stray rule selectively could remove ours instead.
// The firewall still blocks traffic during the brief rewrite. Safe to call
// repeatedly.
func Ensure(nl Netlink, in Inbound) error {
	if err := nl.RouteReplace(unreachableDefault()); err != nil {
		return fmt.Errorf("adding the unreachable default to table %d: %w", TunnelTable, err)
	}
	existing, err := nl.RuleList(unix.AF_INET)
	if err != nil {
		return fmt.Errorf("listing routing rules: %w", err)
	}
	for _, p := range foreignPriorities(existing) {
		if err := clearPriority(nl, p, len(existingAt(existing, p))); err != nil {
			return err
		}
	}
	rules := rulesFor(in)
	for _, p := range rulePriorities() {
		want, have := requiredAt(rules, p), existingAt(existing, p)
		if sameRules(want, have) {
			continue
		}
		if err := clearPriority(nl, p, len(have)); err != nil {
			return err
		}
		for _, r := range want {
			if err := nl.RuleAdd(r.netlink()); err != nil {
				return fmt.Errorf("adding rule %d (%s): %w", r.Priority, r.Why, err)
			}
		}
	}
	return removeStrays(nl, existing)
}

// removeStrays deletes the rules at priority 0 and the routes that could
// take unmarked traffic around the tunnel table.
func removeStrays(nl Netlink, rules []netlink.Rule) error {
	for _, r := range strayRulesAtZero(rules) {
		// Deleted with every attribute as listed: the kernel then cannot
		// take the local rule, which shares the priority, instead.
		if err := nl.RuleDel(&r); err != nil && !errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("deleting routing rule %v: %w", r, err)
		}
	}
	stray, err := strayRoutes(nl)
	if err != nil {
		return err
	}
	for _, r := range stray {
		if err := nl.RouteDel(&r); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("deleting route %v: %w", r, err)
		}
	}
	return nil
}

// strayRulesAtZero lists the rules at priority 0, before all of ours, other
// than the kernel's lookup in the local table. One that looks up another
// table, or jumps past rule 32765 (goto), would take unmarked traffic around
// the tunnel table.
func strayRulesAtZero(rules []netlink.Rule) []netlink.Rule {
	var out []netlink.Rule
	for _, r := range rules {
		if r.Priority == 0 && (r.Table != unix.RT_TABLE_LOCAL || r.Goto > 0) {
			out = append(out, r)
		}
	}
	return out
}

// strayRoutes lists the routes that could take unmarked traffic out of
// anything but the tunnel. Unmarked traffic looks up three tables:
//   - local (rule 0): the kernel puts only local and broadcast routes there,
//     so any unicast route is stray;
//   - main (rule 32764), all but its default routes: only the connected
//     routes the kernel makes for the addresses on each link (Docker's
//     networks). Any other route, even one "on link" with no gateway, can
//     reach the internet: a neighbour entry for the gateway's MAC is enough;
//   - the tunnel table (rule 32765): only the tunnel's routes, out of wg0,
//     and the unreachable default; anything else, a "throw" included, could
//     send traffic on to the main table's default route.
func strayRoutes(nl Netlink) ([]netlink.Route, error) {
	wg := -1
	if link, err := nl.LinkByName(Interface); err == nil {
		wg = link.Attrs().Index
	}
	addrs, err := nl.AddrList(nil, unix.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("listing addresses: %w", err)
	}
	var out []netlink.Route
	for _, table := range []int{unix.RT_TABLE_LOCAL, unix.RT_TABLE_MAIN, TunnelTable} {
		routes, err := nl.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, fmt.Errorf("listing routing table %d: %w", table, err)
		}
		for _, r := range routes {
			if r.Table == table && isStray(r, wg, addrs) { // the filter is a request: check the table
				out = append(out, r)
			}
		}
	}
	return out, nil
}

// isStray applies strayRoutes' rule for r's table; wg is wg0's index (-1:
// none), addrs the IPv4 addresses of every link.
func isStray(r netlink.Route, wg int, addrs []netlink.Addr) bool {
	switch r.Table {
	case unix.RT_TABLE_LOCAL:
		return r.Type == unix.RTN_UNICAST
	case unix.RT_TABLE_MAIN:
		return r.Type == unix.RTN_UNICAST && prefixLen(r) > 0 && !connected(r, addrs)
	case TunnelTable:
		tunnel := wg > 0 && r.LinkIndex == wg && r.Type == unix.RTN_UNICAST && onLink(r)
		return !tunnel && !isUnreachableDefault(r)
	}
	return false
}

func prefixLen(r netlink.Route) int {
	if r.Dst == nil {
		return 0
	}
	ones, _ := r.Dst.Mask.Size()
	return ones
}

// onLink reports whether r sends packets straight out of its interface, to
// hosts on that link, with no gateway, multipath or encapsulation.
func onLink(r netlink.Route) bool {
	return r.Scope == netlink.SCOPE_LINK && r.Gw == nil && len(r.MultiPath) == 0 && r.Via == nil && r.Encap == nil
}

// connected reports whether r is the route the kernel made for an address:
// on link, protocol kernel, and exactly the prefix of an address on r's
// link. The protocol alone proves nothing ("ip route add ... proto kernel"),
// so the address must be there too.
func connected(r netlink.Route, addrs []netlink.Addr) bool {
	if !onLink(r) || r.Protocol != unix.RTPROT_KERNEL || r.Dst == nil {
		return false
	}
	for _, a := range addrs {
		if a.LinkIndex != r.LinkIndex || a.IPNet == nil {
			continue
		}
		prefix := net.IPNet{IP: a.IP.Mask(a.Mask), Mask: a.Mask}
		if prefix.String() == r.Dst.String() {
			return true
		}
	}
	return false
}

func isUnreachableDefault(r netlink.Route) bool {
	return r.Type == unix.RTN_UNREACHABLE && prefixLen(r) == 0 && r.Priority == unreachableMetric
}

// kernelPriorities hold the rules every namespace starts with (local, main,
// default). They are left alone: with ours in front they are harmless.
var kernelPriorities = map[int]bool{0: true, 32766: true, 32767: true}

// foreignPriorities lists, once each, the priorities holding rules that are
// neither piavpn's nor the kernel's. Any such rule could route around the
// tunnel table, so it is removed.
func foreignPriorities(rules []netlink.Rule) []int {
	ours := rulePriorities()
	seen := map[int]bool{}
	var out []int
	for _, r := range rules {
		if !slices.Contains(ours, r.Priority) && !kernelPriorities[r.Priority] && !seen[r.Priority] {
			seen[r.Priority] = true
			out = append(out, r.Priority)
		}
	}
	return out
}

// clearPriority deletes every rule at a priority, identifying them by
// priority alone so the kernel cannot pick a different one.
func clearPriority(nl Netlink, priority, count int) error {
	for i := 0; i < count; i++ {
		r := netlink.NewRule()
		r.Family = unix.AF_INET
		r.Priority = priority
		if err := nl.RuleDel(r); err != nil && !errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("clearing routing rules at priority %d: %w", priority, err)
		}
	}
	return nil
}

// Check reports every difference from the routing required while in is open,
// without changing anything. None means routing is intact.
func Check(nl Netlink, in Inbound) []string {
	var problems []string
	existing, err := nl.RuleList(unix.AF_INET)
	if err != nil {
		return []string{"cannot list routing rules: " + err.Error()}
	}
	for _, p := range foreignPriorities(existing) {
		problems = append(problems, fmt.Sprintf("unexpected routing rule at priority %d (not piavpn's, not the kernel's)", p))
	}
	rules := rulesFor(in)
	for _, p := range rulePriorities() {
		want, have := requiredAt(rules, p), existingAt(existing, p)
		if !sameRules(want, have) {
			problems = append(problems, ruleProblems(want, have)...)
		}
	}
	routes, err := nl.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: TunnelTable}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return append(problems, "cannot list the tunnel table: "+err.Error())
	}
	hasUnreachable := false
	for _, r := range routes {
		if r.Type == unix.RTN_UNREACHABLE && (r.Dst == nil || r.Dst.String() == "0.0.0.0/0") {
			hasUnreachable = true
		}
	}
	if !hasUnreachable {
		problems = append(problems, fmt.Sprintf("table %d has no unreachable default route", TunnelTable))
	}
	return append(problems, strayProblems(nl, existing)...)
}

// ruleProblems says how the rules at one priority differ from want.
func ruleProblems(want []Rule, have []netlink.Rule) []string {
	var problems []string
	for _, w := range want {
		i := slices.IndexFunc(have, w.matches)
		if i < 0 {
			problems = append(problems, fmt.Sprintf("routing rule %d is missing (%s)", w.Priority, w.Why))
			continue
		}
		have = slices.Delete(slices.Clone(have), i, i+1)
	}
	for _, k := range have {
		problems = append(problems, fmt.Sprintf("unexpected routing rule at priority %d: %v", k.Priority, k))
	}
	return problems
}

// strayProblems reports what removeStrays would delete.
func strayProblems(nl Netlink, rules []netlink.Rule) []string {
	var problems []string
	for _, r := range strayRulesAtZero(rules) {
		problems = append(problems, fmt.Sprintf("unexpected routing rule at priority 0 (before all of piavpn's): %v", r))
	}
	stray, err := strayRoutes(nl)
	if err != nil {
		return append(problems, err.Error())
	}
	for _, r := range stray {
		problems = append(problems, fmt.Sprintf("unexpected route in table %d (it could bypass the tunnel): %v", r.Table, r))
	}
	return problems
}
