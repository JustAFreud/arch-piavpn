package firewall

import (
	"flag"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

// goldenSpecs are rendered and compared with testdata/<name>.nft. Review a
// diff in those files like a diff in the firewall itself.
var goldenSpecs = map[string]Spec{
	"closed": {},
	"full": {
		InboundPorts:  []uint16{8080, 6881},
		WebUISources:  []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.0.0.5/32")},
		WGEndpoint:    netip.MustParseAddrPort("198.51.100.7:1337"),
		BootstrapIPs:  []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("9.9.9.9")},
		ForwardedPort: 47000,
	},
	"webui-any-source": {InboundPorts: []uint16{8080}},
}

func TestRenderGolden(t *testing.T) {
	for name, spec := range goldenSpecs {
		t.Run(name, func(t *testing.T) {
			got, err := Render(spec)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", name+".nft")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := fs.ReadFile(os.DirFS("testdata"), name+".nft")
			if err != nil {
				t.Fatalf("%v (run 'go test ./internal/firewall -update' to create it)", err)
			}
			if got != string(want) {
				t.Errorf("rendered ruleset differs from %s; if the change is intended, run with -update and review the diff", path)
			}
		})
	}
}

func TestRenderRejectsBadSpecs(t *testing.T) {
	bad := map[string]Spec{
		"port zero":       {InboundPorts: []uint16{0}},
		"ipv6 source":     {WebUISources: []netip.Prefix{netip.MustParsePrefix("fd00::/8")}},
		"ipv6 endpoint":   {WGEndpoint: netip.MustParseAddrPort("[2001:db8::1]:1337")},
		"endpoint port 0": {WGEndpoint: netip.AddrPortFrom(netip.MustParseAddr("198.51.100.7"), 0)},
		"ipv6 bootstrap":  {BootstrapIPs: []netip.Addr{netip.MustParseAddr("::1")}},
		"zero source":     {WebUISources: []netip.Prefix{{}}},
	}
	for name, spec := range bad {
		if _, err := Render(spec); err == nil {
			t.Errorf("%s: Render accepted it", name)
		}
	}
}
