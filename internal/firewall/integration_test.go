//go:build integration

// Integration tests: run against the real kernel and the image's nft, as
// root in a throwaway privileged container with no network (see
// test/integration/run.sh). They send real packets to prove what is blocked.
package firewall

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
)

// Addresses on the fake eth0. 192.0.2.0/24 is reserved for documentation, so
// nothing real is ever reached.
const (
	ethAddr   = "192.0.2.2/24"
	gateway   = "192.0.2.1"
	endpoint  = "192.0.2.50"
	bootstrap = "192.0.2.60"
	otherHost = "192.0.2.99"
)

var liveSpec = Spec{
	InboundPorts: []uint16{8080},
	WGEndpoint:   netip.MustParseAddrPort(endpoint + ":1337"),
	BootstrapIPs: []netip.Addr{netip.MustParseAddr(bootstrap)},
}

// run executes a fixed shell command from these tests.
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

// setup gives the namespace a fake eth0 with a default route, like the
// container's Docker network, and removes any previous piavpn table.
func setup(t *testing.T) *Firewall {
	t.Helper()
	sh(t, "ip link set lo up")
	sh(t, "ip link del eth0 2>/dev/null; ip link add eth0 type dummy && ip addr add "+ethAddr+" dev eth0 && ip link set eth0 up")
	sh(t, "ip route replace default via "+gateway+" dev eth0")
	_, _ = run("nft delete table inet piavpn") // absent on first run
	fw := New(ExecRunner{})
	if err := fw.Apply(context.Background(), liveSpec); err != nil {
		t.Fatal(err)
	}
	return fw
}

// sendUDP sends one datagram with the given socket mark (0: none) and
// returns the send error. A firewall drop on output shows up as EPERM.
func sendUDP(t *testing.T, mark int, dst string) error {
	t.Helper()
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if mark != 0 {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	conn, err := d.DialContext(context.Background(), "udp4", dst)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("leak-test"))
	return err
}

// sendUDPBound sends one datagram from a socket bound to an interface with
// SO_BINDTODEVICE, which any process may do (qBittorrent binds to wg0 this way).
func sendUDPBound(t *testing.T, dev, dst string) error {
	t.Helper()
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
		}); err != nil {
			return err
		}
		return serr
	}}
	conn, err := d.DialContext(context.Background(), "udp4", dst)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("leak-test"))
	return err
}

// connectTCP tries a TCP connection with a mark. EPERM means the firewall
// dropped the SYN; a timeout means it left (nothing answers on the dummy link).
func connectTCP(t *testing.T, mark int, dst string) error {
	t.Helper()
	d := net.Dialer{Timeout: 300 * time.Millisecond, Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
		}); err != nil {
			return err
		}
		return serr
	}}
	conn, err := d.DialContext(context.Background(), "tcp4", dst)
	if err == nil {
		_ = conn.Close()
	}
	return err
}

func TestLiveApplyPassesVerify(t *testing.T) {
	setup(t)
	for name, spec := range goldenSpecs {
		fw := New(ExecRunner{})
		if err := fw.Apply(context.Background(), spec); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if p := fw.Check(context.Background()); len(p) != 0 {
			t.Errorf("%s: %v", name, p)
		}
	}
}

// counters reads the firewall's blocked_egress counter and the packets sent
// by eth0, so a test can tell whether a packet was dropped or really left.
func counters(t *testing.T) (blocked, sent int) {
	t.Helper()
	out := sh(t, "nft list counter inet piavpn blocked_egress; cat /sys/class/net/eth0/statistics/tx_packets")
	fields := strings.Fields(out)
	for i, f := range fields {
		if f == "packets" && i+1 < len(fields) {
			if _, err := fmt.Sscan(fields[i+1], &blocked); err != nil {
				t.Fatalf("parsing the counter: %v", err)
			}
		}
	}
	if _, err := fmt.Sscan(fields[len(fields)-1], &sent); err != nil {
		t.Fatalf("parsing tx_packets: %v", err)
	}
	return blocked, sent
}

// TCP drops cannot be seen in the connect error (the kernel just retries),
// so each case is judged by the counters: a blocked packet increments
// blocked_egress and never appears on eth0.
func TestLiveEgressRules(t *testing.T) {
	setup(t)
	tests := []struct {
		name    string
		send    func() error
		blocked bool
	}{
		{"unmarked UDP", func() error { return sendUDP(t, 0, otherHost+":9") }, true},
		{"unmarked UDP to the endpoint", func() error { return sendUDP(t, 0, endpoint+":1337") }, true},
		{"WireGuard mark to the endpoint", func() error { return sendUDP(t, MarkWireGuard, endpoint+":1337") }, false},
		{"WireGuard mark to another host", func() error { return sendUDP(t, MarkWireGuard, otherHost+":1337") }, true},
		{"WireGuard mark to another port", func() error { return sendUDP(t, MarkWireGuard, endpoint+":51820") }, true},
		{"DNS mark out of eth0", func() error { return sendUDP(t, MarkDNS, otherHost+":443") }, true},
		{"WebUI mark out of eth0", func() error { return sendUDP(t, MarkWebUI, otherHost+":8080") }, true},
		{"bootstrap mark, HTTPS to an allowed address", func() error { return connectTCP(t, MarkBootstrap, bootstrap+":443") }, false},
		{"bootstrap mark, port 1337 to an allowed address", func() error { return connectTCP(t, MarkBootstrap, bootstrap+":1337") }, false},
		{"bootstrap mark, HTTPS to another address", func() error { return connectTCP(t, MarkBootstrap, otherHost+":443") }, true},
		{"bootstrap mark, other port", func() error { return connectTCP(t, MarkBootstrap, bootstrap+":80") }, true},
		{"bootstrap mark, UDP", func() error { return sendUDP(t, MarkBootstrap, bootstrap+":443") }, true},
		{"unmarked TCP", func() error { return connectTCP(t, 0, otherHost+":443") }, true},
		{"unmarked UDP from a socket bound to eth0", func() error { return sendUDPBound(t, "eth0", "8.8.8.8:9") }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blockedBefore, sentBefore := counters(t)
			err := tt.send()
			blockedAfter, sentAfter := counters(t)
			dropped := blockedAfter > blockedBefore
			left := sentAfter > sentBefore
			if tt.blocked && (!dropped || left) {
				t.Errorf("not blocked: dropped=%t left eth0=%t (err = %v)", dropped, left, err)
			}
			if !tt.blocked && (dropped || !left) {
				t.Errorf("blocked, but should be allowed: dropped=%t left eth0=%t (err = %v)", dropped, left, err)
			}
		})
	}
}

// Any DNS query, to any server, must end up at the local forwarder.
func TestLiveDNSRedirect(t *testing.T) {
	setup(t)
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	blockedBefore, _ := counters(t)
	if err := sendUDP(t, 0, "8.8.8.8:53"); err != nil {
		t.Fatalf("query to 8.8.8.8 was not redirected: %v", err)
	}
	if blockedAfter, _ := counters(t); blockedAfter != blockedBefore {
		t.Error("the redirected query was counted as blocked")
	}
	if err := pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "leak-test" {
		t.Fatalf("local forwarder did not receive the query: %v", err)
	}
	// TCP queries (large answers) are redirected too.
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := connectTCP(t, 0, "1.1.1.1:53"); err != nil {
		t.Errorf("TCP query to 1.1.1.1 was not redirected: %v", err)
	}
	// The forwarder's own upstream traffic (mark 0x5153) is not redirected:
	// it is routed normally and, off the tunnel, dropped.
	if err := sendUDP(t, MarkDNS, "8.8.8.8:53"); !errors.Is(err, syscall.EPERM) {
		t.Errorf("forwarder upstream query outside the tunnel was not dropped: %v", err)
	}
}

// Found by the security audit (A-010): queries to Docker's resolver
// (127.0.0.11) were left alone, and without a dns: setting it answers from
// the host's network. Docker's own redirect of 127.0.0.11:53 runs after ours
// (nat output at -100), so a socket on 127.0.0.11:53 stands for it here.
func TestLiveQueriesToDockersResolverReachTheForwarder(t *testing.T) {
	setup(t)
	sh(t, "ip addr add 127.0.0.11/8 dev lo")
	var lc net.ListenConfig
	forwarder, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer forwarder.Close()
	docker, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.11:53")
	if err != nil {
		t.Fatal(err)
	}
	defer docker.Close()
	received := func(pc net.PacketConn) bool {
		_ = pc.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 64)
		n, _, err := pc.ReadFrom(buf)
		return err == nil && string(buf[:n]) == "leak-test"
	}
	for _, dst := range []string{"127.0.0.11:53", "127.0.0.1:53"} {
		if err := sendUDP(t, 0, dst); err != nil {
			t.Fatalf("sending to %s: %v", dst, err)
		}
		if atForwarder, atDocker := received(forwarder), received(docker); !atForwarder || atDocker {
			t.Errorf("query to %s: reached the forwarder %t, Docker's resolver %t", dst, atForwarder, atDocker)
		}
	}
	// Docker's resolver really listens on a random port, which Docker's
	// rules redirect port 53 to; nothing may reach it there either.
	if err := sendUDP(t, 0, "127.0.0.11:40053"); !errors.Is(err, syscall.EPERM) {
		t.Errorf("a query to Docker's resolver on its own port was not dropped: %v", err)
	}
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.11:40053")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := connectTCP(t, 0, "127.0.0.11:40053"); err == nil {
		t.Error("a TCP connection to Docker's resolver on its own port was not dropped")
	}
}

func TestLiveIPv6Dropped(t *testing.T) {
	setup(t)
	if out, err := run("ip -6 addr add 2001:db8::2/64 dev eth0 nodad && ip -6 route add default via 2001:db8::1 dev eth0"); err != nil {
		t.Skipf("IPv6 unavailable in this kernel/container: %v %s", err, out)
	}
	var d net.Dialer
	conn, err := d.DialContext(context.Background(), "udp6", "[2001:db8::99]:9")
	if err != nil {
		t.Skipf("no IPv6 socket: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); !errors.Is(err, syscall.EPERM) {
		t.Errorf("IPv6 packet was not dropped: %v", err)
	}
}

// Other tables in the namespace (Docker's DNS rules) must survive an apply.
func TestLiveKeepsOtherTables(t *testing.T) {
	sh(t, "nft add table ip docker_test && nft add chain ip docker_test c")
	defer func() { _, _ = run("nft delete table ip docker_test") }()
	fw := setup(t)
	if err := fw.Apply(context.Background(), liveSpec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sh(t, "nft list tables"), "docker_test") {
		t.Error("applying the firewall removed another table")
	}
}

func TestLiveTamperIsRepaired(t *testing.T) {
	fw := setup(t)
	ctx := context.Background()
	log := discardLogger()
	tampers := map[string]string{
		"table deleted":    "nft delete table inet piavpn",
		"eth0 accept":      `nft insert rule inet piavpn output oifname "eth0" accept`,
		"policy accept":    "nft chain inet piavpn output '{ policy accept; }'",
		"redirect flushed": "nft flush chain inet piavpn dns_redirect",
		"set element":      "nft add element inet piavpn boot_dst '{ 192.0.2.99 }'",
	}
	for name, cmd := range tampers {
		t.Run(name, func(t *testing.T) {
			sh(t, cmd)
			if p := fw.Check(ctx); len(p) == 0 {
				t.Fatal("tampering not detected")
			}
			if !fw.Repair(ctx, log) {
				t.Fatal("not repaired")
			}
			if p := fw.Check(ctx); len(p) != 0 {
				t.Errorf("still wrong after repair: %v", p)
			}
		})
	}
}

// Blocked packets are recorded with their destination for "piavpn status",
// and the recording is not mistaken for tampering.
func TestLiveBlockedEgressIsRecorded(t *testing.T) {
	fw := setup(t)
	_ = sendUDP(t, 0, otherHost+":9")
	_ = sendUDP(t, 0, otherHost+":9")
	_ = connectTCP(t, 0, otherHost+":443")
	b, err := BlockedEgress(context.Background(), ExecRunner{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, d := range b.To {
		got[fmt.Sprintf("%s %s/%d", d.Addr, d.Proto, d.Port)] = d.Packets
	}
	if got[otherHost+" udp/9"] != 2 || got[otherHost+" tcp/443"] == 0 || b.Packets < 3 {
		t.Errorf("Blocked = %+v, want both destinations and at least 3 packets", b)
	}
	if p := fw.Check(context.Background()); len(p) != 0 {
		t.Errorf("recorded destinations reported as a problem: %v", p)
	}
}

// A full blocked_dst set must not let anything through: the drop is a rule
// of its own, after the one that records the destination.
func TestLiveFullBlockedSetStillDrops(t *testing.T) {
	setup(t)
	const sent = 80 // more destinations than the set holds (64)
	for port := 1000; port < 1000+sent; port++ {
		if err := sendUDP(t, 0, fmt.Sprintf("%s:%d", otherHost, port)); !errors.Is(err, syscall.EPERM) {
			t.Fatalf("UDP to port %d: %v, want EPERM (dropped)", port, err)
		}
	}
	b, err := BlockedEgress(context.Background(), ExecRunner{})
	if err != nil {
		t.Fatal(err)
	}
	if b.Packets < sent || len(b.To) > 64 {
		t.Errorf("%d packets counted, %d destinations recorded; want at least %d and at most 64", b.Packets, len(b.To), sent)
	}
}
