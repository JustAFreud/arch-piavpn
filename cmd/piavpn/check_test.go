package main

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/preflight"
)

func fakeConfig(env map[string]string) func() config.Source {
	return func() config.Source {
		return config.Source{
			LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
			FS: fstest.MapFS{
				"run/secrets/pia_username": {Data: []byte("p1234567"), Mode: 0o400},
				"run/secrets/pia_password": {Data: []byte("pw"), Mode: 0o400},
			},
		}
	}
}

func fakeSystem(capEff string) func() preflight.System {
	return func() preflight.System {
		return preflight.System{
			FS: fstest.MapFS{
				"proc/self/status":                          {Data: []byte("CapEff:\t" + capEff + "\nNoNewPrivs:\t1\n")},
				"proc/sys/net/ipv4/conf/all/src_valid_mark": {Data: []byte("1")},
				"proc/sys/net/ipv4/conf/all/rp_filter":      {Data: []byte("2")},
				"proc/sys/net/ipv4/tcp_fwmark_accept":       {Data: []byte("1")},
				"sys/module/wireguard":                      {Mode: 0o555 | 1<<31},
				"etc/resolv.conf":                           {Data: []byte("nameserver 127.0.0.11\n# ExtServers: [127.0.0.1]\n")},
			},
			Interfaces: func() ([]preflight.Interface, error) {
				return []preflight.Interface{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("172.29.0.2/24")}}}, nil
			},
		}
	}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name     string
		env      map[string]string
		capEff   string
		wantCode int
		want     []string
	}{
		{"all good", map[string]string{"PIA_REGIONS": "uk"}, "0000000000001000", 0,
			[]string{"ok: regions [uk]", "Container:\n  ok"}},
		{"bad config", map[string]string{"WG_MTU": "9"}, "0000000000001000", 1,
			[]string{"error: PIA_REGIONS: required", "error: WG_MTU:", "Fix the errors above"}},
		{"bad container", map[string]string{"PIA_REGIONS": "uk"}, "0000000000000000", 1,
			[]string{"error: capabilities: NET_ADMIN is missing"}},
		{"DoH server on the LAN", map[string]string{"PIA_REGIONS": "uk", "DNS_PROVIDER": "custom",
			"DNS_UPSTREAMS": "https://9.9.9.9/dns-query#dns.quad9.net,https://192.168.1.53/dns-query#dns.lan"}, "0000000000001000", 1,
			[]string{"error: DNS_UPSTREAMS: 192.168.1.53 is not an internet address", "Fix the errors above"}},
		{"plain servers may be PIA's own", map[string]string{"PIA_REGIONS": "uk", "DNS_MODE": "plain", "DNS_PROVIDER": "custom",
			"DNS_UPSTREAMS": "10.0.0.242"}, "0000000000001000", 0,
			[]string{"ok: regions [uk]"}},
		{"plain servers the tunnel cannot reach", map[string]string{"PIA_REGIONS": "uk", "DNS_MODE": "plain", "DNS_PROVIDER": "custom",
			"DNS_UPSTREAMS": "9.9.9.9,192.168.1.53,127.0.0.1,0.0.0.0"}, "0000000000001000", 1,
			[]string{"error: DNS_UPSTREAMS: 192.168.1.53 cannot be reached", "error: DNS_UPSTREAMS: 127.0.0.1 cannot be reached", "error: DNS_UPSTREAMS: 0.0.0.0 cannot be reached"}},
	}
	defer func(c func() config.Source, s func() preflight.System) { configSource, liveSystem = c, s }(configSource, liveSystem)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configSource, liveSystem = fakeConfig(tt.env), fakeSystem(tt.capEff)
			var out bytes.Buffer
			if code := run([]string{"check"}, &out, &out); code != tt.wantCode {
				t.Errorf("exit code %d, want %d\n%s", code, tt.wantCode, out.String())
			}
			for _, w := range tt.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output lacks %q:\n%s", w, out.String())
				}
			}
		})
	}
}
