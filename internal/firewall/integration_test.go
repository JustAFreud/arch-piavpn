//go:build integration

// Integration tests: run against the real kernel and the image's nft, as
// root in a throwaway privileged container with no network (see
// test/integration/run.sh). They send real packets to prove what is blocked.
package firewall

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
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

// sockOpt is a socket's Control that runs set on it before it is used.
func sockOpt(set func(fd int) error) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = set(int(fd)) }); err != nil {
			return err
		}
		return serr
	}
}

// withMark gives the socket a mark (0: none, as any socket has).
func withMark(mark int) func(_, _ string, c syscall.RawConn) error {
	return sockOpt(func(fd int) error { return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, mark) })
}

// sendUDP sends one datagram with the given socket mark (0: none) and
// returns the send error. A firewall drop on output shows up as EPERM.
func sendUDP(t *testing.T, mark int, dst string) error {
	t.Helper()
	return sendUDPFrom(net.Dialer{Control: withMark(mark)}, dst)
}

// sendUDPBound sends one datagram from a socket bound to an interface with
// SO_BINDTODEVICE, which any process may do (qBittorrent binds to wg0 this way).
func sendUDPBound(t *testing.T, dev, dst string) error {
	t.Helper()
	return sendUDPFrom(net.Dialer{Control: sockOpt(func(fd int) error {
		return syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
	})}, dst)
}

func sendUDPFrom(d net.Dialer, dst string) error {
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
	d := net.Dialer{Timeout: 300 * time.Millisecond, Control: withMark(mark)}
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
		if p := fw.check(context.Background()); len(p) != 0 {
			t.Errorf("%s: %v", name, p)
		}
	}
}

// counters reads the firewall's blocked_egress counter and the packets sent
// by eth0, so a test can tell whether a packet was dropped or really left.
func counters(t *testing.T) (blocked, sent int) {
	t.Helper()
	_, count, _ := strings.Cut(sh(t, "nft list counter inet piavpn blocked_egress"), "packets ")
	if _, err := fmt.Sscan(count, &blocked); err != nil {
		t.Fatalf("parsing the counter: %v", err)
	}
	return blocked, txPackets(t)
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

// listenConfig makes listening sockets with a mark (0: none), as "piavpn
// run" makes its own with MarkListener.
func listenConfig(mark int) net.ListenConfig {
	return net.ListenConfig{Control: withMark(mark)}
}

// udpAnswered: a datagram to dst comes back from an echo server there.
func udpAnswered(t *testing.T, dst string) bool {
	t.Helper()
	var d net.Dialer
	conn, err := d.DialContext(context.Background(), "udp4", dst)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := conn.Write([]byte("q")); err != nil {
		return false
	}
	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	return err == nil && string(buf[:n]) == "q"
}

// tcpAnswered: a connection to dst is accepted and echoes a line.
func tcpAnswered(t *testing.T, dst string) bool {
	t.Helper()
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := d.DialContext(context.Background(), "tcp4", dst)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := conn.Write([]byte("q")); err != nil {
		return false
	}
	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	return err == nil && string(buf[:n]) == "q"
}

// echo serves UDP or TCP echo on addr with a socket carrying mark, until
// the test ends.
func echo(t *testing.T, network, addr string, mark int) {
	t.Helper()
	lc := listenConfig(mark)
	if network == "udp4" {
		pc, err := lc.ListenPacket(context.Background(), network, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 64)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], from)
			}
		}()
		return
	}
	ln, err := lc.Listen(context.Background(), network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 64)
			if n, err := c.Read(buf); err == nil {
				_, _ = c.Write(buf[:n])
			}
			_ = c.Close()
		}
	}()
}

// Found by the security audit (F-01): any program in the namespace may bind
// piavpn's ports on 127.0.0.1 while they are free, and then answers its DNS
// and receives the control API's password. Loopback traffic for them must
// reach only sockets with piavpn's listener mark, whatever address the other
// socket is bound to; accepted TCP connections keep the listener's mark.
func TestLiveOwnPortsReachOnlyPiavpnsSockets(t *testing.T) {
	setup(t)
	answered := map[string]func(*testing.T, string) bool{"udp4": udpAnswered, "tcp4": tcpAnswered}
	dns, api := strconv.Itoa(DNSPort), strconv.Itoa(ControlAPIPort)
	for _, c := range []struct{ network, port string }{{"udp4", dns}, {"tcp4", dns}, {"tcp4", api}} {
		dst := "127.0.0.1:" + c.port
		for _, bind := range []string{"127.0.0.1", "0.0.0.0"} {
			t.Run(fmt.Sprintf("another program on %s %s:%s", c.network, bind, c.port), func(t *testing.T) {
				echo(t, c.network, bind+":"+c.port, 0)
				if answered[c.network](t, dst) {
					t.Errorf("%s %s reached a socket without piavpn's mark", c.network, dst)
				}
			})
		}
		t.Run(fmt.Sprintf("piavpn on %s %s", c.network, dst), func(t *testing.T) {
			echo(t, c.network, dst, MarkListener)
			for i := range 20 {
				if !answered[c.network](t, dst) {
					t.Fatalf("%s %s: request %d to piavpn's socket went unanswered", c.network, dst, i+1)
				}
			}
		})
	}
	if out := sh(t, "nft list counter inet piavpn foreign_listener"); strings.Contains(out, "packets 0 ") {
		t.Errorf("nothing was dropped for a socket without the mark: the cases above prove nothing\n%s", out)
	}
}

// Any DNS query, to any server, must end up at the local forwarder.
func TestLiveDNSRedirect(t *testing.T) {
	setup(t)
	lc := listenConfig(MarkListener) // the forwarder's sockets carry piavpn's mark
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
	marked := listenConfig(MarkListener) // the forwarder's socket carries piavpn's mark
	forwarder, err := marked.ListenPacket(context.Background(), "udp4", "127.0.0.1:53")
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
		"verdict map":      "nft insert rule inet piavpn output meta l4proto vmap '{ udp : accept }'",
	}
	for name, cmd := range tampers {
		t.Run(name, func(t *testing.T) {
			sh(t, cmd)
			if p := fw.check(ctx); len(p) == 0 {
				t.Fatal("tampering not detected")
			}
			if repaired, err := fw.Repair(ctx, log); !repaired || err != nil {
				t.Fatalf("not repaired: %v", err)
			}
			if p := fw.check(ctx); len(p) != 0 {
				t.Errorf("still wrong after repair: %v", p)
			}
		})
	}
}

// Accepts in a verdict map are invariant violations, not only drift: the
// health check, which has no record of what was applied, must see them
// (found by the security validation, B-004).
func TestLiveVerdictMapFailsVerify(t *testing.T) {
	setup(t)
	sh(t, "nft insert rule inet piavpn output meta l4proto vmap '{ udp : accept }'")
	if p := VerifyLive(context.Background(), ExecRunner{}); !strings.Contains(strings.Join(p, "\n"), "verdict map") {
		t.Errorf("VerifyLive = %v, want the verdict map reported", p)
	}
}

// A table owned by another process (flag "owner", its netlink socket held
// open) cannot be replaced: the repair must fail, say so, and VerifyLive
// must report the table, so that health turns red.
func TestLiveOwnedTableIsReported(t *testing.T) {
	fw := setup(t)
	ctx := context.Background()
	cmds := []string{
		"delete table inet piavpn",
		"add table inet piavpn { flags owner ; }",
		"add chain inet piavpn output { type filter hook output priority 0 ; policy drop ; }",
	}
	holder := exec.CommandContext(ctx, "sh", "-c", `{ printf '%s\n' "$@"; sleep 60; } | nft -i >/dev/null 2>&1`, "sh")
	holder.Args = append(holder.Args, cmds...)
	holder.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // so the cleanup stops nft too, not only sh
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-holder.Process.Pid, syscall.SIGKILL)
		_ = holder.Wait()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if out, _ := run("nft list table inet piavpn"); !strings.Contains(out, "owner") {
				return
			}
		}
		t.Error("the owned table outlived its holder")
	})
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if out, _ := run("nft list table inet piavpn"); strings.Contains(out, "owner") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the owned table did not appear")
		}
	}
	if p := VerifyLive(ctx, ExecRunner{}); !strings.Contains(strings.Join(p, "\n"), `"owner" flag`) {
		t.Errorf("VerifyLive = %v, want the owner flag reported", p)
	}
	if repaired, err := fw.Repair(ctx, discardLogger()); !repaired || err == nil {
		t.Errorf("Repair = %v, %v; want a failed repair", repaired, err)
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
	if p := fw.check(context.Background()); len(p) != 0 {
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

// txPackets is how many frames reached eth0 (a dummy device counts and
// discards what it is given).
func txPackets(t *testing.T) int {
	t.Helper()
	var n int
	if _, err := fmt.Sscan(sh(t, "cat /sys/class/net/eth0/statistics/tx_packets"), &n); err != nil {
		t.Fatal(err)
	}
	return n
}

// sendFrame writes one Ethernet frame to eth0 through a packet socket, as a
// container with NET_RAW can, optionally past the queueing layer
// (PACKET_QDISC_BYPASS). The frame is UDP to otherHost, or an ARP request.
func sendFrame(t *testing.T, bypass bool, etherType uint16) error {
	t.Helper()
	ifc, err := net.InterfaceByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if bypass {
		const packetQdiscBypass = 20 // linux/if_packet.h
		if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetQdiscBypass, 1); err != nil {
			t.Fatal(err)
		}
	}
	frame := make([]byte, 60)
	copy(frame, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	binary.BigEndian.PutUint16(frame[12:], etherType)
	if etherType == syscall.ETH_P_IP {
		ip := frame[14:]
		ip[0], ip[8], ip[9] = 0x45, 64, syscall.IPPROTO_UDP
		ip[3] = 46 // total length
		copy(ip[12:16], netip.MustParsePrefix(ethAddr).Addr().AsSlice())
		copy(ip[16:20], netip.MustParseAddr(otherHost).AsSlice())
		ip[22], ip[23] = 0x04, 0xd2 // UDP to port 1234
	}
	ll := &syscall.SockaddrLinklayer{Ifindex: ifc.Index, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	return syscall.Sendto(fd, frame, 0, ll)
}

// Found by the security audit (A-002): frames a container with NET_RAW
// writes to eth0 through a packet socket pass no hook of table inet piavpn.
// The egress filter drops them, queued or not, and lets through what the IP
// stack routed (here, WireGuard to its endpoint) and ARP.
func TestLiveEgressFilterDropsRawFrames(t *testing.T) {
	setup(t)
	ctx := context.Background()
	nft := ExecRunner{}
	if err := EgressSupported(ctx, nft); err != nil {
		t.Fatalf("this kernel cannot load the egress filter: %v", err)
	}
	if err := ApplyEgress(ctx, nft); err != nil {
		t.Fatal(err)
	}

	before := txPackets(t)
	if err := sendUDP(t, MarkWireGuard, endpoint+":1337"); err != nil {
		t.Fatalf("WireGuard to its endpoint: %v", err)
	}
	if got := txPackets(t) - before; got != 1 {
		t.Errorf("a routed packet: %d frames reached eth0, want 1", got)
	}

	for _, bypass := range []bool{false, true} {
		before = txPackets(t)
		err := sendFrame(t, bypass, syscall.ETH_P_IP)
		if got := txPackets(t) - before; got != 0 {
			t.Errorf("a raw frame (qdisc bypass %t) reached eth0 (send: %v)", bypass, err)
		}
	}
	if n, err := RawFramesDropped(ctx, nft); err != nil || n != 2 {
		t.Errorf("raw_frames = %d, %v; want 2", n, err)
	}

	before = txPackets(t)
	if err := sendFrame(t, false, syscall.ETH_P_ARP); err != nil {
		t.Fatalf("ARP: %v", err)
	}
	if got := txPackets(t) - before; got != 1 {
		t.Errorf("ARP: %d frames reached eth0, want 1", got)
	}
	if p := VerifyEgressLive(ctx, nft); len(p) > 0 {
		t.Errorf("the applied filter fails its check: %v\n%s", p, sh(t, "nft -j list table netdev piavpn_egress"))
	}

	// If eth0 goes away and comes back, older kernels delete the chain with
	// the device, and the check reports it; Linux 6.16 and later keep the
	// chain and bind it to the new eth0 by name. Either way the check never
	// passes while raw frames get through.
	sh(t, "ip link del eth0 && ip link add eth0 type dummy && ip link set eth0 up")
	if p := VerifyEgressLive(ctx, nft); len(p) == 0 {
		before = txPackets(t)
		err := sendFrame(t, false, syscall.ETH_P_IP)
		if got := txPackets(t) - before; got != 0 {
			t.Errorf("after eth0 was replaced the filter passes its check, yet a raw frame reached eth0 (send: %v)", err)
		}
	}
	if err := ApplyEgress(ctx, nft); err != nil {
		t.Errorf("re-applying on the new eth0: %v", err)
	}
}

// Found by a security validation (V-01): with table inet piavpn gone, a socket
// bound to eth0, which needs no privilege, sends to any address as if it were
// on the Docker network. The egress filter must drop it, and everything else
// without one of piavpn's marks, on its own.
func TestLiveEgressFilterNeedsPiavpnsMarks(t *testing.T) {
	setup(t)
	ctx := context.Background()
	nft := ExecRunner{}
	if err := ApplyEgress(ctx, nft); err != nil {
		t.Fatal(err)
	}
	sh(t, "nft delete table inet piavpn")
	// Nothing in the namespace refuses it: what stops it below is the filter.
	const internet = "198.51.100.1:9"
	tests := []struct {
		name string
		send func() error
		want int // frames that reach eth0
	}{
		{"bound to eth0, to the internet", func() error { return sendUDPBound(t, "eth0", internet) }, 0},
		{"not bound, to the Docker network", func() error { return sendUDP(t, 0, otherHost+":9") }, 0},
		{"the DNS forwarder's mark", func() error { return sendUDP(t, MarkDNS, internet) }, 0},
		{"the listeners' mark", func() error { return sendUDP(t, MarkListener, internet) }, 0},
		{"WireGuard's mark", func() error { return sendUDP(t, MarkWireGuard, internet) }, 1},
		{"the bootstrap mark", func() error { return sendUDP(t, MarkBootstrap, internet) }, 1},
		{"the WebUI's mark", func() error { return sendUDP(t, MarkWebUI, internet) }, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := txPackets(t)
			err := tt.send()
			if got := txPackets(t) - before; got != tt.want {
				t.Errorf("%d frames reached eth0, want %d (send: %v)", got, tt.want, err)
			}
		})
	}
	// They had a route, so none may be reported as a frame written directly:
	// that report says a container has NET_RAW.
	if n, err := RawFramesDropped(ctx, nft); err != nil || n != 0 {
		t.Errorf("raw_frames = %d, %v; want 0", n, err)
	}
	if n, err := parseCounter([]byte(sh(t, "nft -j list table netdev piavpn_egress")), "unmarked"); err != nil || n != 4 {
		t.Errorf("unmarked = %d, %v; want 4", n, err)
	}
	sh(t, "nft delete table netdev piavpn_egress") // the control
	before := txPackets(t)
	if err := sendUDPBound(t, "eth0", internet); err != nil {
		t.Fatal(err)
	}
	if got := txPackets(t) - before; got != 1 {
		t.Errorf("without the filter, %d frames from a socket bound to eth0 left, want 1: the cases above prove nothing", got)
	}
}

// A socket bound to eth0 stays bound when its DNS query is redirected to
// 127.0.0.1, so the kernel would send the query out of eth0. The firewall must
// drop it, before even an ARP request for 127.0.0.1 leaves.
func TestLiveRedirectedQueriesStayOffTheWire(t *testing.T) {
	setup(t)
	_ = sendUDP(t, MarkWireGuard, endpoint+":1337") // this one leaves, and is counted
	if _, sent := counters(t); sent == 0 {
		t.Fatal("eth0 counts no packets, so the check below proves nothing")
	}
	for _, network := range []string{"udp4", "tcp4"} {
		blockedBefore, sentBefore := counters(t)
		d := net.Dialer{Timeout: 300 * time.Millisecond, Control: sockOpt(func(fd int) error {
			return syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, "eth0")
		})}
		conn, err := d.DialContext(context.Background(), network, "8.8.8.8:53")
		if err == nil {
			_, err = conn.Write([]byte("leak-test"))
			_ = conn.Close()
		}
		blocked, sent := counters(t)
		if blocked == blockedBefore || sent != sentBefore {
			t.Errorf("%s query from a socket bound to eth0: %d dropped, %d left (err = %v)", network, blocked-blockedBefore, sent-sentBefore, err)
		}
	}
}
