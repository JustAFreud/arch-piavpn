package netcfg

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/vishvananda/netlink"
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
	SuppressPrefixLen int // -1: off; 0: ignore default routes in Table
	Why               string
}

// Rules are checked in priority order; lower numbers first. The kernel's own
// rules (local 0, main 32766, default 32767) stay as they are.
//
// Rule 32764 gives unmarked traffic the Docker network's own route. The
// kernel's reverse-path filter needs it: it checks the sender of every
// incoming packet, ARP included, with an unmarked lookup, and without a route
// back to the Docker network the host could not even find the container's
// address. The cost is that, with the firewall removed, the Docker host is
// reachable; the internet still is not.
var Rules = []Rule{
	{100, firewall.MarkBootstrap, false, unix.RT_TABLE_MAIN, -1, "piavpn's bootstrap calls use the normal route while the tunnel is down"},
	{110, firewall.MarkWebUI, false, unix.RT_TABLE_MAIN, -1, "WebUI replies go back to the LAN, not into the tunnel"},
	{32764, 0, false, unix.RT_TABLE_MAIN, 0, "local and Docker network routes, but never the main default route"},
	{32765, firewall.MarkWireGuard, true, TunnelTable, -1, "everything except WireGuard's own packets goes to the tunnel table"},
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
}

// SystemNetlink uses the current network namespace.
type SystemNetlink struct{}

// RuleList implements Netlink.
func (SystemNetlink) RuleList(family int) ([]netlink.Rule, error) { return netlink.RuleList(family) }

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

func (r Rule) netlink() *netlink.Rule {
	n := netlink.NewRule()
	n.Family = unix.AF_INET
	n.Priority = r.Priority
	n.Table = r.Table
	n.Invert = r.Invert
	n.SuppressPrefixlen = r.SuppressPrefixLen
	if r.Mark != 0 {
		n.Mark = r.Mark
		mask := uint32(0xffffffff)
		n.Mask = &mask
	}
	return n
}

// matches reports whether a kernel rule is exactly this rule.
func (r Rule) matches(k netlink.Rule) bool {
	mask := uint32(0)
	if k.Mask != nil {
		mask = *k.Mask
	}
	wantMask := uint32(0)
	if r.Mark != 0 {
		wantMask = 0xffffffff
	}
	return k.Priority == r.Priority && k.Table == r.Table && k.Mark == r.Mark && mask == wantMask &&
		k.Invert == r.Invert && k.SuppressPrefixlen == r.SuppressPrefixLen &&
		k.Src == nil && k.Dst == nil && k.IifName == "" && k.OifName == "" && k.Goto <= 0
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

// Ensure makes the rules and the unreachable route exactly as required. A
// priority holding anything other than exactly our rule is cleared and
// rewritten: the kernel deletes the first rule matching only the attributes
// given, so deleting a stray rule selectively could remove ours instead.
// The firewall still blocks traffic during the brief rewrite. Safe to call
// repeatedly.
func Ensure(nl Netlink) error {
	if err := nl.RouteReplace(unreachableDefault()); err != nil {
		return fmt.Errorf("adding the unreachable default to table %d: %w", TunnelTable, err)
	}
	existing, err := nl.RuleList(unix.AF_INET)
	if err != nil {
		return fmt.Errorf("listing routing rules: %w", err)
	}
	for _, p := range foreignPriorities(existing) {
		if err := clearPriority(nl, p, countAt(existing, p)); err != nil {
			return err
		}
	}
	for _, want := range Rules {
		var atPriority []netlink.Rule
		for _, k := range existing {
			if k.Priority == want.Priority {
				atPriority = append(atPriority, k)
			}
		}
		if len(atPriority) == 1 && want.matches(atPriority[0]) {
			continue
		}
		if err := clearPriority(nl, want.Priority, len(atPriority)); err != nil {
			return err
		}
		if err := nl.RuleAdd(want.netlink()); err != nil {
			return fmt.Errorf("adding rule %d (%s): %w", want.Priority, want.Why, err)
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
//   - main (rule 32764), all but its default routes: a route there may reach
//     only what is on a link already (Docker's network, the connected
//     routes), never through a gateway;
//   - the tunnel table (rule 32765): only the tunnel's routes, out of wg0,
//     and the unreachable default; anything else, a "throw" included, could
//     send traffic on to the main table's default route.
func strayRoutes(nl Netlink) ([]netlink.Route, error) {
	wg := -1
	if link, err := nl.LinkByName(Interface); err == nil {
		wg = link.Attrs().Index
	}
	var out []netlink.Route
	for _, table := range []int{unix.RT_TABLE_LOCAL, unix.RT_TABLE_MAIN, TunnelTable} {
		routes, err := nl.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, fmt.Errorf("listing routing table %d: %w", table, err)
		}
		for _, r := range routes {
			if r.Table == table && isStray(r, wg) { // the filter is a request: check the table
				out = append(out, r)
			}
		}
	}
	return out, nil
}

// isStray applies strayRoutes' rule for r's table; wg is wg0's index (-1:
// none).
func isStray(r netlink.Route, wg int) bool {
	switch r.Table {
	case unix.RT_TABLE_LOCAL:
		return r.Type == unix.RTN_UNICAST
	case unix.RT_TABLE_MAIN:
		return r.Type == unix.RTN_UNICAST && prefixLen(r) > 0 && !onLink(r)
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
	ours := map[int]bool{}
	for _, r := range Rules {
		ours[r.Priority] = true
	}
	seen := map[int]bool{}
	var out []int
	for _, r := range rules {
		if !ours[r.Priority] && !kernelPriorities[r.Priority] && !seen[r.Priority] {
			seen[r.Priority] = true
			out = append(out, r.Priority)
		}
	}
	return out
}

func countAt(rules []netlink.Rule, priority int) int {
	n := 0
	for _, r := range rules {
		if r.Priority == priority {
			n++
		}
	}
	return n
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

// Check reports every difference from the required routing, without changing
// anything. None means routing is intact.
func Check(nl Netlink) []string {
	var problems []string
	existing, err := nl.RuleList(unix.AF_INET)
	if err != nil {
		return []string{"cannot list routing rules: " + err.Error()}
	}
	for _, p := range foreignPriorities(existing) {
		problems = append(problems, fmt.Sprintf("unexpected routing rule at priority %d (not piavpn's, not the kernel's)", p))
	}
	for _, want := range Rules {
		found := false
		for _, k := range existing {
			if k.Priority != want.Priority {
				continue
			}
			if want.matches(k) {
				found = true
			} else {
				problems = append(problems, fmt.Sprintf("unexpected routing rule at priority %d: %v", k.Priority, k))
			}
		}
		if !found {
			problems = append(problems, fmt.Sprintf("routing rule %d is missing (%s)", want.Priority, want.Why))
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
