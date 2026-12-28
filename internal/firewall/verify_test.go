package firewall

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// live-full.json is testdata/full.nft as a real kernel lists it. If the
// template changes, make it again, in this directory:
//
//	docker run --rm --network none --cap-add NET_ADMIN -v "$PWD/testdata:/t:ro" --entrypoint bash \
//	  arch-piavpn:dev -c 'nft -f /t/full.nft && nft -j list table inet piavpn' | jq . > testdata/live-full.json
func loadLive(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile("testdata/live-full.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func encode(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// items returns the nftables array for editing.
func items(doc map[string]any) []any { return doc["nftables"].([]any) }

func ruleOf(item any) map[string]any {
	m, _ := item.(map[string]any)
	r, _ := m["rule"].(map[string]any)
	return r
}

func addRule(doc map[string]any, chain string, index int, exprJSON string) {
	var expr []any
	if err := json.Unmarshal([]byte(exprJSON), &expr); err != nil {
		panic(err)
	}
	newRule := map[string]any{"rule": map[string]any{"family": "inet", "table": "piavpn", "chain": chain, "expr": expr}}
	// Insert before the index-th rule of the chain.
	all := items(doc)
	n := 0
	for i, it := range all {
		if r := ruleOf(it); r != nil && r["chain"] == chain {
			if n == index {
				doc["nftables"] = append(all[:i:i], append([]any{newRule}, all[i:]...)...)
				return
			}
			n++
		}
	}
	doc["nftables"] = append(all, newRule)
}

func removeRules(doc map[string]any, chain string, contains string) {
	var kept []any
	for _, it := range items(doc) {
		if r := ruleOf(it); r != nil && r["chain"] == chain {
			b, _ := json.Marshal(r["expr"])
			if strings.Contains(string(b), contains) {
				continue
			}
		}
		kept = append(kept, it)
	}
	doc["nftables"] = kept
}

func setTable(doc map[string]any, key string, value any) {
	for _, it := range items(doc) {
		if tb, ok := it.(map[string]any)["table"].(map[string]any); ok {
			tb[key] = value
		}
	}
}

func setChain(doc map[string]any, name, key, value string) {
	for _, it := range items(doc) {
		if c, ok := it.(map[string]any)["chain"].(map[string]any); ok && c["name"] == name {
			c[key] = value
		}
	}
}

// ownPortUDP is the input rule for UDP 53 on 127.0.0.1 as nft prints it,
// with extra conditions (JSON, each ending in a comma) and the given mark.
func ownPortUDP(extra string, mark int) string {
	return `[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},` +
		`{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"127.0.0.1"}},` + extra +
		`{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":53}},` +
		fmt.Sprintf(`{"match":{"op":"!=","left":{"socket":{"key":"mark"}},"right":%d}},{"drop":null}]`, mark)
}

// dnsRedirectRule is the DNS redirect as nft reports it, with extra
// conditions in front and the port it redirects to.
func dnsRedirectRule(extra string, port int) string {
	return `[` + extra + `{"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":20819}},` +
		`{"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"127.0.0.1"}},` +
		`{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},` +
		`{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},` +
		fmt.Sprintf(`{"redirect":{"port":%d}}]`, port)
}

func TestVerifyAcceptsTheRealRuleset(t *testing.T) {
	if v := Verify(encode(t, loadLive(t))); len(v) != 0 {
		t.Errorf("violations in the real ruleset:\n%s", strings.Join(v, "\n"))
	}
}

// Each case weakens the real ruleset the way a bug or an attacker might,
// and Verify must report it.
func TestVerifyCatchesWeakenedRulesets(t *testing.T) {
	const ethAccept = `[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth0"}},{"accept":null}]`
	tests := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"output policy accept", func(d map[string]any) { setChain(d, "output", "policy", "accept") }, "chain output must be"},
		{"input policy accept", func(d map[string]any) { setChain(d, "input", "policy", "accept") }, "chain input must be"},
		{"forward missing", func(d map[string]any) {
			var kept []any
			for _, it := range items(d) {
				if c, ok := it.(map[string]any)["chain"].(map[string]any); ok && c["name"] == "forward" {
					continue
				}
				kept = append(kept, it)
			}
			d["nftables"] = kept
		}, "chain forward is missing"},
		{"redirected queries may leave by another interface", func(d map[string]any) { removeRules(d, "postrouting", `"127.0.0.0"`) }, "chain postrouting: no rule first drops"},
		{"plain eth0 accept", func(d map[string]any) { addRule(d, "output", 99, ethAccept) }, "accept rule is not one of the allowed ones"},
		{"bootstrap without destination set", func(d map[string]any) {
			addRule(d, "output", 99, `[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth0"}},{"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":20816}},{"accept":null}]`)
		}, "not one of the allowed ones"},
		{"wireguard mark to any address", func(d map[string]any) {
			addRule(d, "output", 99, `[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth0"}},{"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":51820}},{"accept":null}]`)
		}, "not one of the allowed ones"},
		{"redirected traffic accepted to any address", func(d map[string]any) {
			addRule(d, "output", 99, `[{"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}},{"accept":null}]`)
		}, "not one of the allowed ones"},
		// Right but for one condition: each accept needs all of its own.
		{"webui replies in either direction", func(d map[string]any) {
			addRule(d, "output", 99, `[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth0"}},{"match":{"op":"==","left":{"ct":{"key":"mark"}},"right":1}},{"accept":null}]`)
		}, "not one of the allowed ones"},
		{"dns to any address", func(d map[string]any) {
			addRule(d, "output", 99, `[{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"accept":null}]`)
		}, "not one of the allowed ones"},
		{"dns to the forwarder, not redirected", func(d map[string]any) {
			addRule(d, "output", 99, `[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"127.0.0.1"}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"accept":null}]`)
		}, "not one of the allowed ones"},
		{"forward accept", func(d map[string]any) { addRule(d, "forward", 0, `[{"accept":null}]`) }, "chain forward: accept rule"},
		{"inbound ports open to any network", func(d map[string]any) {
			removeRules(d, "input", `"@webui_src"`)
			addRule(d, "input", 99, `[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":"@inbound"}},{"accept":null}]`)
		}, "accept"},
		{"input accepts all of eth0", func(d map[string]any) {
			addRule(d, "input", 99, `[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},{"accept":null}]`)
		}, "chain input: accept rule"},
		{"jump hides rules", func(d map[string]any) { addRule(d, "output", 2, `[{"jump":{"target":"other"}}]`) }, "cannot be verified"},
		{"goto hides rules", func(d map[string]any) { addRule(d, "output", 2, `[{"goto":{"target":"other"}}]`) }, "cannot be verified"},
		{"queue lets a program decide", func(d map[string]any) { addRule(d, "output", 2, `[{"queue":null}]`) }, "cannot be verified"},
		{"continue is not one of ours", func(d map[string]any) { addRule(d, "output", 2, `[{"continue":null}]`) }, "cannot be verified"},
		{"ipv6 drop removed", func(d map[string]any) { removeRules(d, "output", `"ipv6"`) }, "chain output: an accept rule comes before the IPv6 drop"},
		{"ipv6 drop after wg0 accept", func(d map[string]any) {
			removeRules(d, "input", `"ipv6"`)
			addRule(d, "input", 99, `[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv6"}},{"drop":null}]`)
		}, "chain input: an accept rule comes before the IPv6 drop"},
		{"ipv6 drop narrowed by a condition", func(d map[string]any) {
			removeRules(d, "output", `"ipv6"`)
			addRule(d, "output", 0, `[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv6"}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth9"}},{"drop":null}]`)
		}, "chain output: an accept rule comes before the IPv6 drop"},
		{"dns redirect removed", func(d map[string]any) { removeRules(d, "dns_redirect", "redirect") }, "DNS redirect rule"},
		{"dns redirect narrowed by a condition", func(d map[string]any) {
			removeRules(d, "dns_redirect", "redirect")
			addRule(d, "dns_redirect", 0, dnsRedirectRule(`{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.1"}},`, 53))
		}, "DNS redirect rule"},
		{"dns redirect to another port", func(d map[string]any) {
			removeRules(d, "dns_redirect", "redirect")
			addRule(d, "dns_redirect", 0, dnsRedirectRule("", 5353))
		}, "DNS redirect rule"},
		{"queries accepted before the dns redirect", func(d map[string]any) {
			addRule(d, "dns_redirect", 0, `[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.1"}},{"accept":null}]`)
		}, "DNS redirect rule"},
		// Verdict maps hide what they accept (found by the security
		// validation, B-004): "meta l4proto vmap { udp : accept }", and the
		// same with a named map.
		{"accept in an anonymous verdict map", func(d map[string]any) {
			addRule(d, "output", 2, `[{"vmap":{"key":{"meta":{"key":"l4proto"}},"data":{"set":[["udp",{"accept":null}]]}}}]`)
		}, "verdict map"},
		{"named verdict map", func(d map[string]any) {
			addRule(d, "output", 2, `[{"vmap":{"key":{"meta":{"key":"l4proto"}},"data":"@vm"}}]`)
		}, "verdict map"},
		{"verdict map in input", func(d map[string]any) {
			addRule(d, "input", 2, `[{"vmap":{"key":{"meta":{"key":"iifname"}},"data":{"set":[["eth0",{"accept":null}]]}}}]`)
		}, "chain input: rule decides by a verdict map"},
		{"verdict inside another expression", func(d map[string]any) {
			addRule(d, "output", 2, `[{"map":{"key":{"meta":{"key":"l4proto"}},"data":{"set":[["udp",{"accept":null}]]}}}]`)
		}, "verdict map"},
		// The rules that keep piavpn's own ports for its sockets (F-01): gone,
		// narrowed, after the loopback accept, or for another mark.
		{"own-port rule for UDP 53 removed", func(d map[string]any) { removeRules(d, "input", `"protocol":"udp"`) }, "udp dport == 53"},
		{"own-port rule for TCP 53 and 8000 removed", func(d map[string]any) { removeRules(d, "input", `{"set":[53,8000]}`) }, `tcp dport == {"set":[53,8000]}`},
		{"own-port rule narrowed by a condition", func(d map[string]any) {
			removeRules(d, "input", `"protocol":"udp"`)
			addRule(d, "input", 0, ownPortUDP(`{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"10.9.9.9"}},`, MarkListener))
		}, "udp dport == 53"},
		{"own-port rule after the loopback accept", func(d map[string]any) {
			removeRules(d, "input", `"protocol":"udp"`)
			addRule(d, "input", 99, ownPortUDP("", MarkListener))
		}, "udp dport == 53"},
		{"own-port rule for another mark", func(d map[string]any) {
			removeRules(d, "input", `"protocol":"udp"`)
			addRule(d, "input", 0, ownPortUDP("", MarkDNS))
		}, "udp dport == 53"},
		{"table owned by another process", func(d map[string]any) { setTable(d, "flags", []any{"owner"}) }, `"owner" flag`},
		{"table owned, flag as a string", func(d map[string]any) { setTable(d, "flags", "owner") }, `"owner" flag`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := loadLive(t)
			tt.mutate(doc)
			v := Verify(encode(t, doc))
			if !strings.Contains(strings.Join(v, "\n"), tt.want) {
				t.Errorf("want a violation containing %q, got:\n%s", tt.want, strings.Join(v, "\n"))
			}
		})
	}
}

func TestVerifyRejectsGarbage(t *testing.T) {
	for _, in := range []string{"", "{", `{"nftables":[]}`, `{"nftables":[{"metainfo":{}}]}`} {
		if v := Verify([]byte(in)); len(v) == 0 {
			t.Errorf("Verify(%q) found nothing wrong", in)
		}
	}
}

// FuzzVerify: Verify parses kernel output and must never panic on it.
func FuzzVerify(f *testing.F) {
	data, err := os.ReadFile("testdata/live-full.json")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte(`{"nftables":[{"rule":{"chain":"output","expr":[{"match":{"left":{"concat":[1]}}}]}}]}`))
	f.Fuzz(func(_ *testing.T, in []byte) { Verify(in) })
}
