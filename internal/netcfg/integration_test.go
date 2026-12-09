//go:build integration

// Integration tests: real kernel, as root in a throwaway privileged
// container with no network (see test/integration/run.sh).
package netcfg

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/JustAFreud/arch-piavpn/internal/firewall"
)

func run(cmd string) (string, error) {
	out, err := exec.CommandContext(context.Background(), "sh", "-c", cmd).CombinedOutput() //nolint:gosec // commands are constants in this file
	return string(out), err
}

func sh(t *testing.T, cmd string) string {
	t.Helper()
	out, err := run(cmd)
	if err != nil {
		t.Fatalf("%s: %v: %s", cmd, err, out)
	}
	return out
}

// setup recreates a fake eth0 on 192.0.2.0/24 with a default route, like the
// container's Docker network, and applies the routing.
func setup(t *testing.T) {
	t.Helper()
	sh(t, "ip link set lo up")
	_, _ = run("ip link del eth0; ip link del wg0")
	sh(t, "ip link add eth0 type dummy && ip addr add 192.0.2.2/24 dev eth0 && ip link set eth0 up")
	sh(t, "ip route replace default via 192.0.2.1 dev eth0")
	if err := Ensure(SystemNetlink{}); err != nil {
		t.Fatal(err)
	}
	if p := Check(SystemNetlink{}); len(p) != 0 {
		t.Fatalf("after Ensure: %v", p)
	}
}

// unreachable is how "ip route get" reports the unreachable route.
const unreachable = "No route to host"

// routeGet asks the kernel how it would route a packet.
func routeGet(t *testing.T, dst string, mark uint32) string {
	t.Helper()
	cmd := "ip route get " + dst
	if mark != 0 {
		cmd += fmt.Sprintf(" mark 0x%x", mark)
	}
	out, err := run(cmd)
	if err != nil {
		return "error: " + strings.TrimSpace(out)
	}
	return out
}

func TestLiveRoutingDecisions(t *testing.T) {
	setup(t)
	tests := []struct {
		name string
		dst  string
		mark uint32
		want string // substring of "ip route get" output
	}{
		{"unmarked traffic with the tunnel down is unreachable", "8.8.8.8", 0, unreachable},
		{"WireGuard packets use the normal route", "198.51.100.7", firewall.MarkWireGuard, "dev eth0"},
		{"bootstrap calls use the normal route", "203.0.113.10", firewall.MarkBootstrap, "dev eth0"},
		{"WebUI replies use the normal route", "192.168.1.50", firewall.MarkWebUI, "dev eth0"},
		{"DNS forwarder traffic goes to the tunnel table", "9.9.9.9", firewall.MarkDNS, unreachable},
		{"the Docker subnet stays reachable", "192.0.2.1", 0, "dev eth0"},
		{"LAN addresses do not leak to the Docker gateway", "192.168.1.50", 0, unreachable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := routeGet(t, tt.dst, tt.mark); !strings.Contains(got, tt.want) {
				t.Errorf("ip route get %s mark 0x%x = %q, want %q", tt.dst, tt.mark, got, tt.want)
			}
		})
	}

	// With a tunnel interface and route, unmarked traffic goes into it.
	sh(t, "ip link add wg0 type dummy && ip link set wg0 up && ip route add default dev wg0 table 51820")
	if got := routeGet(t, "8.8.8.8", 0); !strings.Contains(got, "dev wg0") {
		t.Errorf("with the tunnel up: %q, want dev wg0", got)
	}
	sh(t, "ip link del wg0")
	if got := routeGet(t, "8.8.8.8", 0); !strings.Contains(got, unreachable) {
		t.Errorf("after the tunnel interface vanished: %q, want unreachable", got)
	}
}

// A socket bound to eth0 is a special case: when the lookup fails, the kernel
// assumes the destination is on the local link and sends from eth0 anyway.
// Such a packet can never use the Docker gateway (it is not routed), so it
// cannot leave the Docker network; stopping it at all is the firewall's job
// (see the firewall's integration tests).
func TestLiveBindToEth0NeverUsesTheGateway(t *testing.T) {
	setup(t)
	got := sh(t, "ip route get 8.8.8.8 oif eth0")
	if strings.Contains(got, "via") {
		t.Errorf("a socket bound to eth0 is routed through the gateway: %q", got)
	}
}

func TestLiveTamperIsRepaired(t *testing.T) {
	tampers := map[string]string{
		"catch-all rule deleted":     "ip rule del pref 32765",
		"bootstrap rule deleted":     "ip rule del pref 100",
		"rogue rule at our priority": "ip rule add pref 110 lookup main",
		"unreachable route deleted":  "ip route del unreachable default table 51820",
		"WebUI rule replaced":        "ip rule del pref 110 && ip rule add pref 110 lookup main",
		"suppress rule replaced":     "ip rule del pref 32764 && ip rule add pref 32764 lookup main",
		"foreign main rule added":    "ip rule add pref 50 lookup main",
	}
	for name, cmd := range tampers {
		t.Run(name, func(t *testing.T) {
			setup(t)
			sh(t, cmd)
			if p := Check(SystemNetlink{}); len(p) == 0 {
				t.Fatal("tampering not detected")
			}
			if err := Ensure(SystemNetlink{}); err != nil {
				t.Fatal(err)
			}
			if p := Check(SystemNetlink{}); len(p) != 0 {
				t.Errorf("still wrong after Ensure: %v", p)
			}
			if got := routeGet(t, "8.8.8.8", 0); !strings.Contains(got, unreachable) {
				t.Errorf("after repair: %q, want unreachable", got)
			}
		})
	}
}
