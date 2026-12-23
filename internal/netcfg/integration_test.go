//go:build integration

// Integration tests: real kernel, as root in a throwaway privileged
// container with no network (see test/integration/run.sh).
package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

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
	_, _ = run("ip link del eth0; ip link del wg0; ip route flush table 51820")
	sh(t, "ip link add eth0 type dummy && ip addr add 192.0.2.2/24 dev eth0 && ip link set eth0 up")
	sh(t, "ip route replace default via 192.0.2.1 dev eth0")
	if err := Ensure(&SystemNetlink{}, webUI); err != nil {
		t.Fatal(err)
	}
	if p := Check(&SystemNetlink{}, webUI); len(p) != 0 {
		t.Fatalf("after Ensure: %v", p)
	}
}

// webUI is what these tests open: two ports, to two private ranges.
var webUI = Inbound{
	Ports:   []uint16{8080, 9117},
	Sources: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("10.0.0.0/8")},
}

// unreachable is how "ip route get" reports the unreachable route.
const unreachable = "No route to host"

// routeGet asks the kernel how it would route a packet.
func routeGet(t *testing.T, dst string, mark uint32) string {
	t.Helper()
	return routeGetFrom(t, dst, mark, 0)
}

// routeGetFrom is routeGet for a TCP packet from a source port (0: any).
func routeGetFrom(t *testing.T, dst string, mark uint32, port int) string {
	t.Helper()
	cmd := "ip route get " + dst
	if port != 0 {
		cmd += fmt.Sprintf(" ipproto tcp sport %d dport 443", port)
	}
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
		port int    // source port; 0: not TCP
		want string // substring of "ip route get" output
	}{
		{"unmarked traffic with the tunnel down is unreachable", "8.8.8.8", 0, 0, unreachable},
		{"WireGuard packets use the normal route", "198.51.100.7", firewall.MarkWireGuard, 0, "dev eth0"},
		{"bootstrap calls use the normal route", "203.0.113.10", firewall.MarkBootstrap, 0, "dev eth0"},
		{"WebUI replies use the normal route", "192.168.1.50", firewall.MarkWebUI, 8080, "dev eth0"},
		{"so do those of another inbound port, to another network", "10.9.9.9", firewall.MarkWebUI, 9117, "dev eth0"},
		// A socket accepted on an inbound port keeps its mark (next test),
		// and its program can connect it again: from another port, or from
		// the same one to anywhere.
		{"an accepted socket connected again, from another port", "192.168.1.50", firewall.MarkWebUI, 40000, unreachable},
		{"an accepted socket connected again, to the internet", "8.8.8.8", firewall.MarkWebUI, 40000, unreachable},
		{"the same, from the WebUI's port", "8.8.8.8", firewall.MarkWebUI, 8080, unreachable},
		{"the WebUI's port without the mark", "192.168.1.50", 0, 8080, unreachable},
		{"DNS forwarder traffic goes to the tunnel table", "9.9.9.9", firewall.MarkDNS, 0, unreachable},
		{"the Docker subnet stays reachable", "192.0.2.1", 0, 0, "dev eth0"},
		{"LAN addresses do not leak to the Docker gateway", "192.168.1.50", 0, 0, unreachable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := routeGetFrom(t, tt.dst, tt.mark, tt.port); !strings.Contains(got, tt.want) {
				t.Errorf("ip route get %s mark 0x%x sport %d = %q, want %q", tt.dst, tt.mark, tt.port, got, tt.want)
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

// With net.ipv4.tcp_fwmark_accept, which the setup checks require, a socket
// accepted on a listening socket takes the mark of the connection's first
// packet, and keeps it, also when its program disconnects it and connects it
// elsewhere. So the rules at 110 look at more than the mark.
func TestLiveAcceptedSocketKeepsTheMarkOfItsFirstPacket(t *testing.T) {
	setup(t)
	sh(t, "sysctl -qw net.ipv4.tcp_fwmark_accept=1")
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	for _, mark := range []uint32{firewall.MarkWebUI, 0} {
		d := net.Dialer{Timeout: 2 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(mark))
			})
			return errors.Join(err, serr)
		}}
		client, err := d.DialContext(context.Background(), "tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		server, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := server.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var got int
		var gerr error
		if err := raw.Control(func(fd uintptr) {
			got, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK)
		}); err != nil || gerr != nil {
			t.Fatal(err, gerr)
		}
		if uint32(got) != mark { //nolint:gosec // a mark read back from the kernel
			t.Errorf("a connection whose first packet had mark 0x%x was accepted with mark 0x%x", mark, got)
		}
		_ = client.Close()
		_ = server.Close()
	}
}

// A socket bound to eth0 is a special case: when the lookup fails, the kernel
// assumes the destination is on the local link and sends from eth0 anyway.
// Such a packet can never use the Docker gateway (it is not routed). It gets
// as far as whoever on the Docker network answers ARP for its destination:
// nobody, usually, but a host with proxy ARP answers for the whole internet
// and forwards it. Stopping it is the firewall's job, and the egress filter's
// if the firewall is missing (see the firewall's integration tests).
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
		"WebUI rule widened":         "ip rule del pref 110 && ip rule add pref 110 fwmark 0x1 lookup main",
		"WebUI rules removed":        "while ip rule del pref 110 2>/dev/null; do :; done",
		"unreachable route deleted":  "ip route del unreachable default table 51820",
		"WebUI rule replaced":        "ip rule del pref 110 && ip rule add pref 110 lookup main",
		"suppress rule replaced":     "ip rule del pref 32764 && ip rule add pref 32764 lookup main",
		"foreign main rule added":    "ip rule add pref 50 lookup main",
	}
	for name, cmd := range tampers {
		t.Run(name, func(t *testing.T) {
			setup(t)
			sh(t, cmd)
			if p := Check(&SystemNetlink{}, webUI); len(p) == 0 {
				t.Fatal("tampering not detected")
			}
			if err := Ensure(&SystemNetlink{}, webUI); err != nil {
				t.Fatal(err)
			}
			if p := Check(&SystemNetlink{}, webUI); len(p) != 0 {
				t.Errorf("still wrong after Ensure: %v", p)
			}
			if got := routeGet(t, "8.8.8.8", 0); !strings.Contains(got, unreachable) {
				t.Errorf("after repair: %q, want unreachable", got)
			}
		})
	}
}

// Changes that piavpn did not make but that take unmarked traffic around
// the tunnel table: each must route 8.8.8.8 out of eth0 (so the case is
// real), be reported by Check, and be undone by Ensure, without touching
// the kernel's local rule or Docker's routes (found by the security
// validations, A-007 and B-001). An on-link route needs only a neighbour
// entry for the gateway's MAC to reach the internet; the kernel's route
// decision, checked here, is the same with or without one.
func TestLiveBypassesAreDetectedAndRepaired(t *testing.T) {
	const viaGateway, outOfEth0 = "via 192.0.2.1", "dev eth0"
	const replace32765 = "ip rule del pref 32765 && ip rule add pref 32765 not fwmark 0xca6c table 51820 "
	bypasses := map[string]struct {
		cmd      string
		tunnelUp bool   // wg0 has the tunnel's default route in table 51820
		want     string // how "ip route get 8.8.8.8" shows the bypass
	}{
		"rule at priority 0 looking up main":      {"ip rule add pref 0 lookup main", false, viaGateway},
		"rule at priority 0 jumping past 32765":   {"ip rule add pref 0 goto 32766", false, viaGateway},
		"lower-metric default in table 51820":     {"ip route add default via 192.0.2.1 dev eth0 table 51820 metric 1", false, viaGateway},
		"two half-defaults in table 51820":        {"ip route add 0.0.0.0/1 via 192.0.2.1 dev eth0 table 51820 && ip route add 128.0.0.0/1 via 192.0.2.1 dev eth0 table 51820", false, viaGateway},
		"throw in table 51820":                    {"ip route add throw default table 51820 metric 1", false, viaGateway},
		"specific route in the main table":        {"ip route add 8.8.8.0/24 via 192.0.2.1 dev eth0", false, viaGateway},
		"route in the local table":                {"ip route add 8.8.8.0/24 via 192.0.2.1 dev eth0 table local", false, viaGateway},
		"on-link /32 in the main table":           {"ip route add 8.8.8.8/32 dev eth0", false, outOfEth0},
		"on-link half-defaults in the main table": {"ip route add 0.0.0.0/1 dev eth0 && ip route add 128.0.0.0/1 dev eth0", false, outOfEth0},
		"on-link route marked proto kernel":       {"ip route add 8.8.8.0/24 dev eth0 proto kernel scope link", false, outOfEth0},
		"rule 32765 nop, tunnel down":             {replace32765 + "nop", false, viaGateway},
		"rule 32765 nop, tunnel up":               {replace32765 + "nop", true, viaGateway},
		"rule 32765 suppress_ifgroup, tunnel up":  {replace32765 + "suppress_ifgroup 0", true, viaGateway},
	}
	for name, c := range bypasses {
		t.Run(name, func(t *testing.T) {
			setup(t)
			after := unreachable
			if c.tunnelUp {
				sh(t, "ip link add wg0 type dummy && ip link set wg0 up && ip route add default dev wg0 table 51820")
				t.Cleanup(func() { _, _ = run("ip link del wg0") })
				after = "dev wg0"
				if got := routeGet(t, "8.8.8.8", 0); !strings.Contains(got, after) {
					t.Fatalf("before the change: %q, want the tunnel", got)
				}
			}
			sh(t, c.cmd)
			if got := routeGet(t, "8.8.8.8", 0); !strings.Contains(got, c.want) {
				t.Fatalf("the change does not route around the tunnel table (%q); the case is wrong", got)
			}
			if p := Check(&SystemNetlink{}, webUI); len(p) == 0 {
				t.Fatal("not detected")
			}
			if err := Ensure(&SystemNetlink{}, webUI); err != nil {
				t.Fatal(err)
			}
			if p := Check(&SystemNetlink{}, webUI); len(p) != 0 {
				t.Errorf("still wrong after Ensure: %v", p)
			}
			if got := routeGet(t, "8.8.8.8", 0); !strings.Contains(got, after) {
				t.Errorf("after repair: %q, want %q", got, after)
			}
			if got := sh(t, "ip rule show pref 0"); !strings.Contains(got, "lookup local") {
				t.Errorf("the kernel's local rule is gone: %q", got)
			}
			if got := sh(t, "ip route show table main"); !strings.Contains(got, "default via 192.0.2.1") || !strings.Contains(got, "192.0.2.0/24 dev eth0") {
				t.Errorf("Docker's routes are gone: %q", got)
			}
			if got := routeGet(t, "127.0.0.1", 0); !strings.Contains(got, "local 127.0.0.1") {
				t.Errorf("local delivery is broken: %q", got)
			}
		})
	}
}

// Rules reads each rule's action from the kernel: piavpn's own rules
// "look up a table", and a nop is reported as one.
func TestLiveRuleActionsAreRead(t *testing.T) {
	setup(t)
	sh(t, "ip rule add pref 200 nop")
	t.Cleanup(func() { _, _ = run("ip rule del pref 200") })
	rules, err := (&SystemNetlink{}).Rules(syscall.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]uint8{}
	for _, r := range rules {
		seen[r.Priority] = r.Type
	}
	for _, want := range rulesFor(webUI) {
		if seen[want.Priority] != 1 {
			t.Errorf("rule %d: action %d, want 1 (to table)", want.Priority, seen[want.Priority])
		}
	}
	if seen[200] != 3 {
		t.Errorf("the nop rule: action %d, want 3 (nop)", seen[200])
	}
}

// The tunnel's own route and Docker's are not drift.
func TestLiveExpectedRoutesAreNotDrift(t *testing.T) {
	setup(t)
	sh(t, "ip link add wg0 type dummy && ip link set wg0 up && ip route add default dev wg0 table 51820")
	t.Cleanup(func() { _, _ = run("ip link del wg0") })
	sh(t, "ip link add eth1 type dummy && ip addr add 198.18.5.2/24 dev eth1 && ip link set eth1 up") // a second Docker network
	t.Cleanup(func() { _, _ = run("ip link del eth1") })
	if p := Check(&SystemNetlink{}, webUI); len(p) != 0 {
		t.Errorf("reported: %v", p)
	}
}

// startPeer creates a WireGuard peer for ours at 127.0.0.1:51821, with the
// address 10.13.128.1. It is created here and moved to its own namespace:
// WireGuard keeps an interface's UDP socket in the namespace it was created
// in, so the peer still listens on this namespace's loopback.
func startPeer(t *testing.T, ours wgtypes.Key) wgtypes.Key {
	t.Helper()
	_, _ = run("ip netns del peer; ip link del wgpeer")
	t.Cleanup(func() { _, _ = run("ip netns del peer; ip link del wg0") })
	theirs, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	sh(t, "ip netns add peer && ip -n peer link set lo up && ip link add wgpeer type wireguard")
	sh(t, fmt.Sprintf("echo %s | wg set wgpeer private-key /dev/stdin listen-port 51821 peer %s allowed-ips 10.13.1.2/32",
		theirs, ours.PublicKey()))
	sh(t, "ip link set wgpeer netns peer && ip -n peer addr add 10.13.128.1/32 dev wgpeer && ip -n peer link set wgpeer up"+
		" && ip -n peer route add 10.13.1.2/32 dev wgpeer")
	return theirs.PublicKey()
}

// waitHandshake sends unmarked traffic towards the peer until WireGuard
// reports a handshake.
func waitHandshake(t *testing.T, tun *Tunnel) Status {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(context.Background(), "udp4", "10.13.128.1:9")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		_, _ = conn.Write([]byte("hello"))
		if s, err := tun.Status(); err == nil && !s.LastHandshake.IsZero() {
			return s
		}
	}
	t.Fatal("no handshake within 10 s")
	return Status{}
}

// A real handshake, through the kill-switch routing.
func TestLiveTunnelHandshake(t *testing.T) {
	setup(t)
	ours, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	theirs := startPeer(t, ours)

	wg, err := OpenWGDevices()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wg.Close() }()
	tun := &Tunnel{Links: &SystemNetlink{}, WG: wg}
	for range 2 { // idempotent
		if err := tun.EnsureInterface(1420); err != nil {
			t.Fatal(err)
		}
	}
	err = tun.Configure(Peer{
		PrivateKey: ours, PublicKey: theirs,
		Endpoint: netip.MustParseAddrPort("127.0.0.1:51821"), Address: netip.MustParseAddr("10.13.1.2"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := routeGet(t, "10.13.128.1", 0); !strings.Contains(got, "dev wg0") {
		t.Fatalf("unmarked traffic does not use the tunnel: %q", got)
	}
	if s := waitHandshake(t, tun); s.Endpoint != netip.MustParseAddrPort("127.0.0.1:51821") || s.RxBytes == 0 {
		t.Errorf("status after handshake: %+v", s)
	}

	// A reconnect swaps the peer and address but keeps the interface.
	before, _ := (&SystemNetlink{}).LinkByName(Interface)
	if err := tun.Deconfigure(); err != nil {
		t.Fatal(err)
	}
	if s, _ := tun.Status(); s.HasPeer {
		t.Error("peer still present after Deconfigure")
	}
	after, _ := (&SystemNetlink{}).LinkByName(Interface)
	if before.Attrs().Index != after.Attrs().Index {
		t.Error("wg0 was recreated; programs bound to it would lose it")
	}
}
