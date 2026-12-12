package config

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestBootstrapUpstreams(t *testing.T) {
	quad9 := builtinProviders["quad9"]
	custom := []Upstream{{Addr: netip.MustParseAddr("192.0.2.53"), Path: "/dns-query", TLSName: "dns.example"}}
	tests := []struct {
		name string
		dns  DNS
		want []Upstream
	}{
		{"doh uses the configured servers", DNS{Mode: DNSModeDoH, Provider: "custom", Upstreams: custom}, custom},
		{"plain uses the provider's DoH", DNS{Mode: DNSModePlain, Provider: "cloudflare"}, builtinProviders["cloudflare"]},
		{"pia uses the provider's DoH", DNS{Mode: DNSModePIA, Provider: "quad9"}, quad9},
		{"custom plain falls back to Quad9", DNS{Mode: DNSModePlain, Provider: "custom", Upstreams: []Upstream{{Addr: netip.MustParseAddr("192.0.2.53")}}}, quad9},
	}
	for _, tt := range tests {
		if got := tt.dns.BootstrapUpstreams(); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}
