package config

import (
	"strings"
	"testing"
)

// FuzzLoad feeds arbitrary values to the settings that take free text. Load
// must never panic, and anything it accepts must be within the documented
// limits, because later stages (firewall rules, URLs) trust these values.
func FuzzLoad(f *testing.F) {
	f.Add("de-frankfurt", "8080", "6881,6882", "192.168.1.0/24", "1420", "custom", "https://9.9.9.9/dns-query#dns.quad9.net", "p1234567")
	f.Add("uk, ca_toronto", "1", "", "10.0.0.1", "1280", "quad9", "", "user\n")
	f.Add("", "65535", "53", "::1/128", "x", "custom", "http://[::1]/#", "\x00")
	f.Fuzz(func(t *testing.T, regions, webui, inbound, cidrs, mtu, provider, upstreams, username string) {
		env := map[string]string{
			"PIA_REGIONS": regions, "WEBUI_PORT": webui, "INBOUND_PORTS": inbound,
			"WEBUI_ALLOWED_CIDRS": cidrs, "WG_MTU": mtu, "DNS_PROVIDER": provider, "DNS_UPSTREAMS": upstreams,
		}
		files := validFiles()
		files["run/secrets/pia_username"] = secretFile(username)
		cfg, _, err := Load(testSource(env, files))
		if err != nil {
			return
		}
		checkInvariants(t, cfg)
	})
}

func checkInvariants(t *testing.T, cfg *Config) {
	t.Helper()
	checkRegions(t, cfg.PIA.Regions)
	checkNetwork(t, cfg.Network)
	checkUpstreams(t, cfg.DNS)
	if u := cfg.PIA.Username.Value(); u == "" || strings.ContainsAny(u, "\r\n\x00 ") {
		t.Fatalf("accepted username %q", u)
	}
}

func checkRegions(t *testing.T, regions []string) {
	t.Helper()
	if len(regions) == 0 || len(regions) > maxRegions {
		t.Fatalf("accepted %d regions", len(regions))
	}
	for _, r := range regions {
		if !regionID.MatchString(r) {
			t.Fatalf("accepted region %q", r)
		}
	}
}

func checkNetwork(t *testing.T, n Network) {
	t.Helper()
	for _, p := range append([]uint16{n.WebUIPort}, n.InboundPorts...) {
		if _, reserved := reservedPorts[p]; p == 0 || reserved {
			t.Fatalf("accepted port %d", p)
		}
	}
	for _, p := range n.WebUIAllowedCIDRs {
		if !p.Addr().Is4() || p != p.Masked() {
			t.Fatalf("accepted network %v", p)
		}
	}
	if n.WGMTU < minMTU || n.WGMTU > maxMTU {
		t.Fatalf("accepted MTU %d", n.WGMTU)
	}
}

func checkUpstreams(t *testing.T, d DNS) {
	t.Helper()
	for _, u := range d.Upstreams {
		if !u.Addr.Is4() {
			t.Fatalf("accepted upstream address %v", u.Addr)
		}
		if d.Mode == DNSModeDoH && (!strings.HasPrefix(u.Path, "/") || !validHostname(u.TLSName)) {
			t.Fatalf("accepted DoH upstream %+v", u)
		}
	}
}
