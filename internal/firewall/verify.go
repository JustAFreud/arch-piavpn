package firewall

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Verify checks a live ruleset ("nft -j list table inet piavpn") against the
// kill switch's invariants and returns every violation found. It reads the
// kernel's view, not the template, so it also catches tampering and nft or
// kernel behaviour changes. CI runs it on the applied ruleset, and piavpn
// runs it at runtime.
//
// The invariants:
//   - input, forward and output are filter base chains with policy drop;
//   - every output accept has at least the conditions of one allowed shape
//     (loopback, DNS redirected to the local forwarder, the tunnel, WireGuard to its endpoint, WebUI replies,
//     bootstrap HTTPS to its allowed addresses); extra conditions are fine;
//   - every input accept has at least the conditions of an allowed shape;
//   - forward accepts nothing;
//   - in input and output, IPv6 is dropped (all of it: that rule has no other
//     condition) before anything but loopback is accepted;
//   - in input, before anything is accepted, loopback traffic for piavpn's
//     own ports is dropped unless the receiving socket carries
//     MarkListener (ownPortRules, exactly: a drop rule with more conditions
//     would drop less);
//   - the first rule of the DNS redirect chain is the redirect, exactly, and
//     postrouting drops what is addressed to
//     loopback but leaves by another interface (a redirected query from a
//     socket bound to one);
//   - no rule jumps elsewhere, or decides by a verdict map, which would hide
//     what it accepts;
//   - the table has no "owner" flag: piavpn never sets it, and a table
//     owned by another process cannot be replaced, so it could not be
//     repaired.
func Verify(liveJSON []byte) []string {
	rs, err := parseRuleset(liveJSON)
	if err != nil {
		return []string{err.Error()}
	}
	var v []string
	for _, name := range []string{"input", "forward", "output"} { // each on the hook of its name
		c, ok := rs.chains[name]
		switch {
		case !ok:
			v = append(v, fmt.Sprintf("chain %s is missing", name))
		case c.Type != "filter" || c.Hook != name || c.Policy != "drop":
			v = append(v, fmt.Sprintf("chain %s must be a filter chain on hook %s with policy drop (is %s/%s/%s)", name, name, c.Type, c.Hook, c.Policy))
		}
	}
	v = append(v, checkAccepts(rs, "output", outputShapes)...)
	v = append(v, checkAccepts(rs, "input", inputShapes)...)
	v = append(v, checkAccepts(rs, "forward", nil)...)
	v = append(v, checkIPv6First(rs, "input", `meta iifname == "lo"`)...)
	v = append(v, checkIPv6First(rs, "output", `meta oifname == "lo"`)...)
	v = append(v, checkOwnPorts(rs)...)
	v = append(v, checkDNSRedirect(rs)...)
	v = append(v, checkLoopbackStays(rs)...)
	if rs.owned {
		v = append(v, `the table has the "owner" flag, which piavpn never sets: another process holds it, and piavpn cannot replace it`)
	}
	return v
}

// Allowed accept shapes. A rule matches a shape if it has all of its conditions.
var outputShapes = [][]string{
	{`meta oifname == "lo"`},
	{`ip daddr == "127.0.0.1"`, `th dport == 53`, `ct status in "dnat"`},
	{`meta oifname == "wg0"`},
	{`meta oifname == "eth0"`, `meta mark == 51820`, `concat(ip daddr . udp dport) == "@wg_ep"`},
	{`meta oifname == "eth0"`, `ct mark == 1`, `ct direction == "reply"`},
	{`meta oifname == "eth0"`, `meta mark == 20816`, `ip daddr == "@boot_dst"`, `tcp dport == {"set":[443,1337]}`},
}

var inputShapes = [][]string{
	{`meta iifname == "lo"`},
	{`ct state in "established"`},
	{`ct state in ["established","related"]`},
	{`meta iifname == "eth0"`, `tcp dport == "@inbound"`, `ip saddr == "@webui_src"`},
	{`meta iifname == "wg0"`, `th dport == "@fwd_port"`},
}

// ruleset is the part of nft's JSON output that Verify reads.
type ruleset struct {
	chains map[string]chainInfo
	rules  map[string][]rule // by chain, in order
	owned  bool              // the table has the "owner" flag
}

type chainInfo struct {
	Name, Type, Hook, Policy string
	Dev                      json.RawMessage // netdev chains: the device(s)
}

type rule struct {
	conds   []string // canonical conditions, e.g. `meta oifname == "lo"`
	verdict string   // accept, drop, redirect, jump, ..., or "vmap" for a verdict inside a map ("" if none)
	text    string   // for messages
}

func parseRuleset(data []byte) (ruleset, error) {
	var doc struct {
		Nftables []struct {
			Table *struct {
				Flags json.RawMessage `json:"flags"`
			} `json:"table"`
			Chain *chainInfo `json:"chain"`
			Rule  *struct {
				Chain string            `json:"chain"`
				Expr  []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return ruleset{}, fmt.Errorf("cannot parse the live ruleset: %w", err)
	}
	rs := ruleset{chains: map[string]chainInfo{}, rules: map[string][]rule{}}
	for _, item := range doc.Nftables {
		if item.Table != nil && hasFlag(item.Table.Flags, "owner") {
			rs.owned = true
		}
		if item.Chain != nil {
			rs.chains[item.Chain.Name] = *item.Chain
		}
		if item.Rule != nil {
			rs.rules[item.Rule.Chain] = append(rs.rules[item.Rule.Chain], parseRule(item.Rule.Expr))
		}
	}
	if len(rs.chains) == 0 {
		return ruleset{}, fmt.Errorf("the table has no chains (is it loaded?)")
	}
	return rs, nil
}

// hasFlag reports whether nft's "flags" (a string, or a list of strings)
// holds flag.
func hasFlag(raw json.RawMessage, flag string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == flag
	}
	var many []string
	_ = json.Unmarshal(raw, &many) // anything else holds no flag
	for _, f := range many {
		if f == flag {
			return true
		}
	}
	return false
}

// verdicts are the statements that decide a packet's fate or send it on.
var verdicts = map[string]bool{
	"accept": true, "drop": true, "reject": true, "redirect": true, "jump": true, "goto": true, "return": true,
	"queue": true, "continue": true, "dnat": true, "snat": true, "masquerade": true,
}

// parseRule turns nft JSON expressions into canonical condition strings and
// a verdict. Statements it does not know (counter, mangle) are ignored;
// verdicts are always recognised. A verdict map ("vmap"), or a verdict
// anywhere inside an expression (a map's elements), gives the verdict
// "vmap": what it accepts depends on data no shape describes. piavpn's own
// table has none.
func parseRule(exprs []json.RawMessage) rule {
	var r rule
	var texts []string
	for _, raw := range exprs {
		var e map[string]json.RawMessage
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		texts = append(texts, string(raw))
		for key, val := range e {
			switch {
			case key == "match":
				r.conds = append(r.conds, describeMatch(val))
			case verdicts[key]:
				r.verdict = key
				if key == "redirect" { // where to is part of what the rule does
					r.conds = append(r.conds, "redirect to "+compact(val))
				}
			}
		}
	}
	for _, raw := range exprs {
		var e map[string]json.RawMessage
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		for key, val := range e {
			if key == "vmap" || (!verdicts[key] && holdsVerdict(val)) {
				r.verdict = "vmap"
			}
		}
	}
	r.text = strings.Join(texts, " ")
	return r
}

// holdsVerdict reports whether a verdict appears anywhere inside raw.
func holdsVerdict(raw json.RawMessage) bool {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if verdicts[k] || k == "vmap" || walk(val) {
					return true
				}
			}
		case []any:
			for _, item := range x {
				if walk(item) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}

func describeMatch(raw json.RawMessage) string {
	var m struct {
		Op    string          `json:"op"`
		Left  json.RawMessage `json:"left"`
		Right json.RawMessage `json:"right"`
	}
	if json.Unmarshal(raw, &m) != nil {
		return "unparsed " + string(raw)
	}
	return describeOperand(m.Left) + " " + m.Op + " " + compact(m.Right)
}

// describeOperand names the left side of a match: "meta oifname", "ct mark",
// "ip daddr", or concat(...) of several.
func describeOperand(raw json.RawMessage) string {
	var o struct {
		Meta    *struct{ Key string }             `json:"meta"`
		Ct      *struct{ Key string }             `json:"ct"`
		Payload *struct{ Protocol, Field string } `json:"payload"`
		Socket  *struct{ Key string }             `json:"socket"`
		Concat  []json.RawMessage                 `json:"concat"`
	}
	if json.Unmarshal(raw, &o) != nil {
		return compact(raw)
	}
	switch {
	case o.Meta != nil:
		return "meta " + o.Meta.Key
	case o.Ct != nil:
		return "ct " + o.Ct.Key
	case o.Payload != nil:
		return o.Payload.Protocol + " " + o.Payload.Field
	case o.Socket != nil:
		return "socket " + o.Socket.Key
	case o.Concat != nil:
		var parts []string
		for _, p := range o.Concat {
			parts = append(parts, describeOperand(p))
		}
		return "concat(" + strings.Join(parts, " . ") + ")"
	}
	return compact(raw)
}

func compact(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	out, _ := json.Marshal(v) // re-encoding a decoded value cannot fail
	return string(out)
}

func (r rule) has(conds []string) bool {
	for _, want := range conds {
		found := false
		for _, c := range r.conds {
			if c == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// checkAccepts reports accept rules that match no allowed shape, and any
// rule that hands packets to another chain.
func checkAccepts(rs ruleset, chain string, shapes [][]string) []string {
	var v []string
	for _, r := range rs.rules[chain] {
		switch r.verdict {
		case "jump", "goto", "queue", "continue":
			v = append(v, fmt.Sprintf("chain %s: rule passes packets on (%s), which cannot be verified: %s", chain, r.verdict, r.text))
		case "vmap":
			v = append(v, fmt.Sprintf("chain %s: rule decides by a verdict map, which cannot be verified: %s", chain, r.text))
		case "accept":
			ok := false
			for _, s := range shapes {
				if r.has(s) {
					ok = true
					break
				}
			}
			if !ok {
				v = append(v, fmt.Sprintf("chain %s: accept rule is not one of the allowed ones: %s", chain, r.text))
			}
		}
	}
	return v
}

// checkIPv6First makes sure IPv6 is dropped before any accept other than the
// loopback one, so no accept rule can let IPv6 through.
func checkIPv6First(rs ruleset, chain, loopback string) []string {
	for _, r := range rs.rules[chain] {
		if r.verdict == "drop" && r.hasExactly([]string{`meta nfproto == "ipv6"`}) {
			return nil
		}
		if r.verdict == "accept" && !r.has([]string{loopback}) {
			return []string{fmt.Sprintf("chain %s: an accept rule comes before the IPv6 drop: %s", chain, r.text)}
		}
	}
	return []string{fmt.Sprintf("chain %s: no rule drops all IPv6", chain)}
}

// ownPortRules are the input rules that keep piavpn's own ports on
// 127.0.0.1 for piavpn's sockets (see the template), as conditions.
var ownPortRules = [][]string{
	{`meta iifname == "lo"`, `ip daddr == "127.0.0.1"`, fmt.Sprintf(`udp dport == %d`, DNSPort), fmt.Sprintf(`socket mark != %d`, MarkListener)},
	{`meta iifname == "lo"`, `ip daddr == "127.0.0.1"`, fmt.Sprintf(`tcp dport == {"set":[%d,%d]}`, DNSPort, ControlAPIPort), fmt.Sprintf(`socket mark != %d`, MarkListener)},
}

// checkOwnPorts makes sure each of ownPortRules drops, with exactly its
// conditions, before input accepts anything: the loopback accept comes
// first in the chain, and would otherwise let a squatter's traffic in.
func checkOwnPorts(rs ruleset) []string {
	var v []string
	for _, want := range ownPortRules {
		found := false
		for _, r := range rs.rules["input"] {
			if r.verdict == "drop" && r.hasExactly(want) {
				found = true
				break
			}
			if r.verdict == "accept" {
				break
			}
		}
		if !found {
			v = append(v, fmt.Sprintf("chain input: no rule drops %s before the first accept, so another program could answer on piavpn's own ports", strings.Join(want, " ")))
		}
	}
	return v
}

// hasExactly reports whether r has the conditions conds and no others.
func (r rule) hasExactly(conds []string) bool {
	return len(r.conds) == len(conds) && r.has(conds)
}

// dnsRedirect is the rule that sends every query to the forwarder, except the
// forwarder's own and those already going to it.
var dnsRedirect = []string{
	fmt.Sprintf(`meta mark != %d`, MarkDNS), `ip daddr != "127.0.0.1"`, `meta l4proto == {"set":["tcp","udp"]}`,
	fmt.Sprintf(`th dport == %d`, DNSPort), fmt.Sprintf(`redirect to {"port":%d}`, DNSPort),
}

// checkDNSRedirect makes sure the redirect comes first in its chain, with
// exactly its conditions: a rule before it could let queries past, and one
// with more conditions would redirect fewer.
func checkDNSRedirect(rs ruleset) []string {
	c, ok := rs.chains["dns_redirect"]
	if !ok || c.Type != "nat" || c.Hook != "output" {
		return []string{"the DNS redirect chain (nat, output hook) is missing"}
	}
	if rules := rs.rules["dns_redirect"]; len(rules) == 0 || !rules[0].hasExactly(dnsRedirect) {
		return []string{"the DNS redirect rule (port 53 to the local forwarder) is missing, changed, or not the first of its chain"}
	}
	return nil
}

// checkLoopbackStays makes sure postrouting, which sees the interface a packet
// really leaves by, drops loopback destinations on any other than loopback,
// before it accepts anything.
func checkLoopbackStays(rs ruleset) []string {
	want := []string{`meta oifname != "lo"`, `ip daddr == {"prefix":{"addr":"127.0.0.0","len":8}}`}
	if c := rs.chains["postrouting"]; c.Type == "filter" && c.Hook == "postrouting" {
		for _, r := range rs.rules["postrouting"] {
			if r.verdict == "drop" && r.hasExactly(want) {
				return nil
			}
			if r.verdict != "" {
				break
			}
		}
	}
	return []string{"chain postrouting: no rule first drops loopback destinations that leave by another interface, so a redirected DNS query could"}
}
