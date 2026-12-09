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
	return nil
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
	return problems
}
