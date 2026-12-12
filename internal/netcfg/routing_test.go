package netcfg

import (
	"errors"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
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

// RuleDel deletes the first rule at the given priority, like the kernel does
// when only the priority is specified.
func (f *fakeNetlink) RuleDel(r *netlink.Rule) error {
	if f.failDel != nil {
		return f.failDel
	}
	for i, k := range f.rules {
		if k.Priority == r.Priority {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			return nil
		}
	}
	return unix.ENOENT
}

func (f *fakeNetlink) RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error) {
	return f.routes, f.failRoute
}

func (f *fakeNetlink) RouteReplace(r *netlink.Route) error {
	if f.failRoute != nil {
		return f.failRoute
	}
	f.routes = []netlink.Route{*r}
	return nil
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
	if p := Check(nl); len(p) != len(Rules)+1 {
		t.Errorf("fresh namespace: %d problems, want %d (all rules and the route): %v", len(p), len(Rules)+1, p)
	}
	if err := Ensure(nl); err != nil {
		t.Fatal(err)
	}
	if p := Check(nl); len(p) != 0 {
		t.Errorf("after Ensure: %v", p)
	}
	if len(nl.rules) != 3+len(Rules) {
		t.Errorf("got %d rules, want the kernel's 3 plus ours", len(nl.rules))
	}
	if err := Ensure(nl); err != nil || len(nl.rules) != 3+len(Rules) {
		t.Errorf("second Ensure changed things: err=%v rules=%d", err, len(nl.rules))
	}
}

func TestEnsureReplacesWrongRules(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults()}
	if err := Ensure(nl); err != nil {
		t.Fatal(err)
	}
	// Tamper: the catch-all rule now sends everything to main, and an extra
	// copy of a rule appears.
	for i := range nl.rules {
		if nl.rules[i].Priority == 32765 {
			nl.rules[i].Table = unix.RT_TABLE_MAIN
		}
	}
	nl.rules = append(nl.rules, *Rules[0].netlink())
	p := Check(nl)
	if !strings.Contains(strings.Join(p, "\n"), "unexpected routing rule at priority 32765") {
		t.Errorf("changed rule not reported: %v", p)
	}
	if err := Ensure(nl); err != nil {
		t.Fatal(err)
	}
	if p := Check(nl); len(p) != 0 {
		t.Errorf("after Ensure: %v", p)
	}
	if len(nl.rules) != 3+len(Rules) {
		t.Errorf("duplicate not removed: %d rules", len(nl.rules))
	}
}

func TestCheckReportsMissingUnreachableRoute(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults()}
	if err := Ensure(nl); err != nil {
		t.Fatal(err)
	}
	nl.routes = nil
	if p := Check(nl); len(p) != 1 || !strings.Contains(p[0], "no unreachable default") {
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
		if err := Ensure(tt.nl); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: Ensure err = %v, want %q", tt.name, err, tt.want)
		}
	}
	if p := Check(&fakeNetlink{failList: denied}); len(p) != 1 || !strings.Contains(p[0], "cannot list routing rules") {
		t.Errorf("Check with list failure: %v", p)
	}
	nl := &fakeNetlink{rules: kernelDefaults()}
	if err := Ensure(nl); err != nil {
		t.Fatal(err)
	}
	nl.failRoute = denied
	if p := Check(nl); len(p) != 1 || !strings.Contains(p[0], "cannot list the tunnel table") {
		t.Errorf("Check with route failure: %v", p)
	}
}

// A rule at a priority piavpn does not use (here, the main table before the
// tunnel catch-all) would route around the tunnel; it must be found and removed.
func TestForeignRulesAreRemoved(t *testing.T) {
	nl := &fakeNetlink{rules: kernelDefaults()}
	if err := Ensure(nl); err != nil {
		t.Fatal(err)
	}
	for _, prio := range []int{50, 32000, 32000} {
		rogue := netlink.NewRule()
		rogue.Priority, rogue.Table = prio, unix.RT_TABLE_MAIN
		nl.rules = append(nl.rules, *rogue)
	}
	p := Check(nl)
	if len(p) != 2 || !strings.Contains(p[0], "priority 50") || !strings.Contains(p[1], "priority 32000") {
		t.Errorf("Check = %v, want one problem each for priorities 50 and 32000", p)
	}
	if err := Ensure(nl); err != nil {
		t.Fatal(err)
	}
	if p := Check(nl); len(p) != 0 {
		t.Errorf("after Ensure: %v", p)
	}
	if len(nl.rules) != len(kernelDefaults())+len(Rules) {
		t.Errorf("%d rules left, want only the kernel's and ours: %v", len(nl.rules), nl.rules)
	}
}
