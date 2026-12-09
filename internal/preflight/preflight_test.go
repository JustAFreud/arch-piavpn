package preflight

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
)

// goodSystem is a correctly configured vpn container.
func goodSystem() (fstest.MapFS, []Interface) {
	files := fstest.MapFS{
		"proc/self/status":                          {Data: []byte("Name:\tpiavpn\nCapEff:\t0000000000001000\nNoNewPrivs:\t1\n")},
		"proc/sys/net/ipv4/conf/all/src_valid_mark": {Data: []byte("1\n")},
		"proc/sys/net/ipv4/conf/all/rp_filter":      {Data: []byte("2\n")},
		"proc/sys/net/ipv4/tcp_fwmark_accept":       {Data: []byte("1\n")},
		"proc/sys/net/ipv6/conf/all/disable_ipv6":   {Data: []byte("1\n")},
		"sys/module/wireguard/version":              {Data: []byte("1.0.0\n")},
	}
	ifaces := []Interface{
		{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("172.29.0.2/24")}},
	}
	return files, ifaces
}

func system(files fstest.MapFS, ifaces []Interface) System {
	return System{FS: files, Interfaces: func() ([]Interface, error) { return ifaces, nil }}
}

func TestGoodSystemHasNoProblems(t *testing.T) {
	if p := Run(system(goodSystem())); len(p) != 0 {
		t.Errorf("unexpected problems: %v", p)
	}
}

// Each case breaks one thing and expects one problem of the given severity
// whose message contains the fix.
func TestProblems(t *testing.T) {
	tests := []struct {
		name     string
		breakIt  func(fstest.MapFS, *[]Interface)
		severity Severity
		want     string
	}{
		{"no NET_ADMIN", func(f fstest.MapFS, _ *[]Interface) {
			f["proc/self/status"].Data = []byte("CapEff:\t0000000000000000\nNoNewPrivs:\t1\n")
		}, Error, "cap_add: [NET_ADMIN]"},
		{"privileged", func(f fstest.MapFS, _ *[]Interface) {
			f["proc/self/status"].Data = []byte("CapEff:\t000001ffffffffff\nNoNewPrivs:\t1\n")
		}, Warning, "cap_drop: [ALL]"},
		{"new privileges allowed", func(f fstest.MapFS, _ *[]Interface) {
			f["proc/self/status"].Data = []byte("CapEff:\t0000000000001000\nNoNewPrivs:\t0\n")
		}, Warning, "no-new-privileges:true"},
		{"src_valid_mark off", func(f fstest.MapFS, _ *[]Interface) {
			f["proc/sys/net/ipv4/conf/all/src_valid_mark"].Data = []byte("0\n")
		}, Error, "net.ipv4.conf.all.src_valid_mark must be 1"},
		{"rp_filter strict", func(f fstest.MapFS, _ *[]Interface) {
			f["proc/sys/net/ipv4/conf/all/rp_filter"].Data = []byte("1\n")
		}, Error, "rp_filter must be 2"},
		{"fwmark_accept missing", func(f fstest.MapFS, _ *[]Interface) {
			delete(f, "proc/sys/net/ipv4/tcp_fwmark_accept")
		}, Error, "tcp_fwmark_accept must be 1"},
		{"ipv6 on", func(f fstest.MapFS, _ *[]Interface) {
			f["proc/sys/net/ipv6/conf/all/disable_ipv6"].Data = []byte("0\n")
		}, Error, "disable_ipv6=1"},
		{"no wireguard", func(f fstest.MapFS, _ *[]Interface) {
			delete(f, "sys/module/wireguard/version")
		}, Warning, "modprobe wireguard"},
		{"subnet overlaps PIA", func(_ fstest.MapFS, i *[]Interface) {
			(*i)[1].Prefixes = []netip.Prefix{netip.MustParsePrefix("10.8.0.2/16")}
		}, Error, "VPN_SUBNET"},
		{"host network", func(_ fstest.MapFS, i *[]Interface) {
			*i = (*i)[:1]
		}, Error, "network_mode: host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files, ifaces := goodSystem()
			tt.breakIt(files, &ifaces)
			problems := Run(system(files, ifaces))
			if len(problems) != 1 {
				t.Fatalf("got %d problems, want 1: %v", len(problems), problems)
			}
			p := problems[0]
			if p.Severity != tt.severity || !strings.Contains(p.Message, tt.want) {
				t.Errorf("got %v; want %v containing %q", p, tt.severity, tt.want)
			}
			if HasErrors(problems) != (tt.severity == Error) {
				t.Error("HasErrors disagrees with the severity")
			}
		})
	}
}

func TestHostWithoutIPv6IsFine(t *testing.T) {
	files, ifaces := goodSystem()
	delete(files, "proc/sys/net/ipv6/conf/all/disable_ipv6")
	if p := Run(system(files, ifaces)); len(p) != 0 {
		t.Errorf("unexpected problems: %v", p)
	}
}

func TestUnreadableSystemIsAnError(t *testing.T) {
	sys := System{
		FS:         fstest.MapFS{},
		Interfaces: func() ([]Interface, error) { return nil, errors.New("netlink refused") },
	}
	problems := Run(sys)
	if !HasErrors(problems) {
		t.Fatalf("want errors, got %v", problems)
	}
	if !strings.Contains(problems[0].String(), "error: capabilities:") {
		t.Errorf("String() = %q", problems[0].String())
	}
}

func TestLiveInterfacesIncludesLoopback(t *testing.T) {
	ifaces, err := liveInterfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifaces {
		for _, p := range i.Prefixes {
			if p.Addr().IsLoopback() {
				return
			}
		}
	}
	t.Errorf("no loopback address found in %v", ifaces)
}
