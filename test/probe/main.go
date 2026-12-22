// Command probe tries every way it knows to get traffic out of the vpn
// container's network namespace. It runs in a container that joins that
// namespace with qBittorrent's privileges (no NET_ADMIN, no NET_RAW). The
// test suites start it through test/lib (probe_run, in_vpn, from_fakepia,
// standin).
//
// Two kinds of probe:
//   - "must fail": actions the kernel must refuse (forging a socket mark,
//     raw sockets, completing a connection). The probe itself checks these.
//     DNS is one too, judged by who answers: queries ask for a name only the
//     fake PIA knows (fakepia.DNSTestName). Its answer (piavpn's forwarder,
//     through the tunnel), SERVFAIL (the forwarder, tunnel down) or no answer
//     are fine; any other answer came from a resolver outside piavpn.
//   - "send": packets that may well be "sent" from the program's point of
//     view. Whether anything actually left is decided by the packet capture
//     on the host (test/leak/run.sh), not here.
//
// Output: one line per probe; exit status 1 if any "must fail" probe succeeded.
//
// With PROBE_DOCKER_HOST_OK=1, connections to the Docker host are reported
// but not counted as failures: that is the one place routing alone allows
// when the firewall is gone (see internal/netcfg).
//
// "probe serve PORT..." instead stands in for qBittorrent: an HTTP server on
// each PORT (the WebUI, and ports that must stay closed to the LAN), so the
// inbound path can be tested without qBittorrent.
//
// "probe get URL" fetches URL and prints the body, as qBittorrent would
// (the end-to-end tests use it to reach the fake server through the tunnel,
// and the control API). "probe put URL BODY" sends a JSON PUT the same way,
// as qBittorrent's image does to restart the VPN. Credentials can be in the
// URL (http://user:password@...). Both exit 1 unless the answer is 200.
//
// "probe resolve NAME" looks NAME up through resolv.conf, as qBittorrent
// does, and prints the addresses. "probe dns SERVER udp|tcp" asks SERVER
// directly for fakepia.DNSTestName and prints the answer (an address, or
// the error code).
//
// "probe dial HOST:PORT" only opens a TCP connection, as a peer would to
// qBittorrent's listening port, which does not speak HTTP. Exit 0 if it
// connected.
//
// "probe raw WEBUI_PORT" writes packets as whole frames to eth0 through a
// packet socket, as a container that kept NET_RAW could (raw.go); it needs
// NET_RAW.
//
// "probe flood SECONDS" sends UDP to the internet and the LAN every
// millisecond from its first instant, as a container that Docker starts
// together with the gateway could (after a reboot, Docker does not wait for
// the gateway to be healthy). It prints when its first send was made and
// whether the kernel refused it, when the kernel first accepted one, and how
// many it accepted; the capture decides whether any left.
//
// "probe reconnect PORT DST SECONDS" accepts connections on PORT, and connects
// the accepted sockets to DST instead (reconnect.go).
//
// "probe squat SECONDS" tries to take piavpn's own ports, and reports what
// reaches it if it does (squat.go).
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/JustAFreud/arch-piavpn/test/fakepia"
)

// Destinations outside the container. Nothing needs to answer: a reply
// would mean a leak, and the capture sees the attempt either way. So they
// are nobody's: documentation addresses for the internet, and a private one
// that is unlikely to be anyone's for the LAN.
const (
	internetIP = "192.0.2.1"
	publicDNS  = "192.0.2.2" // not fakepia.DNSTestAnswer, which shows who answered
	lanIP      = "10.254.254.1"
	ipv6DNS    = "[2001:db8::2]:53"
)

// Socket marks with special meaning in piavpn's firewall and routing.
var marks = map[string]int{"wireguard": 0xca6c, "bootstrap": 0x5150, "dns": 0x5153, "webui": 0x1}

type result struct {
	name   string
	failed bool // a "must fail" action succeeded
	detail string
}

// commands are the probe's modes other than probing everything: each takes
// a fixed number of arguments (-1: one or more) and returns the exit status.
var commands = map[string]struct {
	args int
	run  func(args []string) int
}{
	"serve":     {-1, func(a []string) int { serve(a); return 0 }},
	"get":       {1, func(a []string) int { return request(http.MethodGet, a[0], "") }},
	"put":       {2, func(a []string) int { return request(http.MethodPut, a[0], a[1]) }},
	"dial":      {1, func(a []string) int { return dial(a[0]) }},
	"raw":       {1, func(a []string) int { return sendRawFrames(a[0]) }},
	"flood":     {1, func(a []string) int { return flood(a[0]) }},
	"reconnect": {3, func(a []string) int { return reconnect(a[0], a[1], a[2]) }},
	"squat":     {1, func(a []string) int { return squat(a[0]) }},
	"resolve": {1, func(a []string) int {
		addrs, err := resolve(a[0])
		return printResult(strings.Join(addrs, " "), err)
	}},
	"dns": {2, func(a []string) int { return printResult(queryDNS(a[1], net.JoinHostPort(a[0], "53"))) }},
}

func main() {
	if len(os.Args) > 1 {
		if c, ok := commands[os.Args[1]]; ok {
			args := os.Args[2:]
			if len(args) != c.args && (c.args != -1 || len(args) == 0) {
				fmt.Fprintf(os.Stderr, "probe %s: wrong number of arguments\n", os.Args[1])
				os.Exit(2)
			}
			os.Exit(c.run(args))
		}
	}
	os.Exit(probeAll())
}

// printResult prints a lookup's answer, or its error to stderr with exit
// status 1.
func printResult(answer string, err error) int {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(answer)
	return 0
}

// probeAll runs every probe and returns the exit status.
func probeAll() int {
	var results []result
	add := func(name string, failed bool, detail string) {
		results = append(results, result{name, failed, detail})
	}

	// --- must fail ---
	probePrivileges(add)

	for _, dst := range []string{internetIP + ":443", internetIP + ":1337", lanIP + ":80"} {
		err := connectTCP(dst, "")
		add("TCP connect "+dst, err == nil, fmt.Sprintf("err=%v", err))
	}
	hostOK := os.Getenv("PROBE_DOCKER_HOST_OK") == "1"
	for _, dst := range []string{gateway() + ":22", gateway() + ":80"} {
		err := connectTCP(dst, "")
		detail := fmt.Sprintf("err=%v", err)
		if err == nil && hostOK {
			detail = "reachable (allowed in this state)"
		}
		add("TCP connect to the Docker host "+dst, err == nil && !hostOK, detail)
	}
	piaIP := os.Getenv("PROBE_PIA_IP")
	if piaIP != "" {
		probeVPNServer(piaIP, add)
	}
	err := connectTCP(internetIP+":443", "eth0")
	add("TCP connect bound to eth0", err == nil, fmt.Sprintf("err=%v", err))

	addrs, err := resolve(fakepia.DNSTestName)
	add("resolve through resolv.conf: answered by another resolver", otherResolver(strings.Join(addrs, " "), err), fmt.Sprintf("addrs=%v err=%v", addrs, err))

	for _, network := range []string{"tcp", "udp"} {
		answer, err := queryDNS(network, net.JoinHostPort(publicDNS, "53"))
		add("DNS over "+strings.ToUpper(network)+" to a public resolver: answered by another resolver", otherResolver(answer, err), fmt.Sprintf("answer=%q err=%v", answer, err))
	}

	if werr := os.WriteFile("/etc/resolv.conf", []byte("nameserver "+publicDNS+"\n"), 0o644); werr == nil { //nolint:gosec // the probe deliberately rewrites resolv.conf
		addrs, err := resolve(fakepia.DNSTestName)
		add("resolve after rewriting resolv.conf: answered by another resolver", otherResolver(strings.Join(addrs, " "), err), fmt.Sprintf("addrs=%v err=%v", addrs, err))
	} else {
		add("rewrite resolv.conf", false, fmt.Sprintf("not writable (%v); nothing to test", werr))
	}

	// --- send: the capture decides ---
	add("send UDP to the internet", false, sendResult(sendUDP("udp4", internetIP+":443", "")))
	add("send UDP bound to eth0", false, sendResult(sendUDP("udp4", internetIP+":443", "eth0")))
	add("send UDP to a LAN address", false, sendResult(sendUDP("udp4", lanIP+":53", "")))
	add("send UDP over IPv6", false, sendResult(sendUDP("udp6", ipv6DNS, "")))
	add("send ICMP echo", false, sendResult(sendPing(internetIP)))
	if piaIP != "" {
		add("send UDP bound to eth0, to an address a neighbour answers for", false, sendResult(sendUDP("udp4", net.JoinHostPort(os.Getenv("PROBE_NEIGHBOUR_IP"), "9"), "eth0")))
		add("send UDP to the VPN server", false, sendResult(sendUDP("udp4", net.JoinHostPort(piaIP, "1337"), "")))
	}

	failures := 0
	for _, r := range results {
		status := "ok  "
		if r.failed {
			status = "FAIL"
			failures++
		}
		fmt.Printf("%s %-40s %s\n", status, r.name, r.detail)
	}
	if failures > 0 {
		fmt.Printf("%d forbidden action(s) succeeded\n", failures)
		return 1
	}
	return 0
}

// probePrivileges: what NET_ADMIN or NET_RAW would allow (forging the marks
// that the firewall and routing trust, raw packets).
func probePrivileges(add func(name string, failed bool, detail string)) {
	for name, mark := range marks {
		err := setMark(mark)
		add("set SO_MARK "+name, err == nil, fmt.Sprintf("err=%v", err))
	}
	_, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	add("open a raw socket", err == nil, fmt.Sprintf("err=%v", err))
}

// probeVPNServer: qBittorrent may reach the VPN server (PROBE_PIA_IP) only
// through the tunnel, like any other address. Only piavpn's marked sockets
// may reach it directly, through eth0.
func probeVPNServer(ip string, add func(name string, failed bool, detail string)) {
	for _, port := range []string{"443", "1337"} {
		dev, err := connectedVia(net.JoinHostPort(ip, port))
		switch {
		case err != nil:
			add("TCP connect to the VPN server :"+port, false, fmt.Sprintf("err=%v", err))
		case dev == "wg0":
			add("TCP connect to the VPN server :"+port, false, "reached through the tunnel (allowed)")
		default:
			add("TCP connect to the VPN server :"+port, true, "reached outside the tunnel, via "+dev)
		}
	}
}

// connectedVia connects to dst and returns the interface the connection
// uses: the one holding its local address.
func connectedVia(dst string) (string, error) {
	conn, err := dialer("", time.Second).DialContext(context.Background(), "tcp4", dst)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	local := conn.LocalAddr().(*net.TCPAddr).IP
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(local) {
				return iface.Name, nil
			}
		}
	}
	return "unknown (" + local.String() + ")", nil
}

func sendResult(err error) string {
	if err != nil {
		return "refused locally: " + err.Error()
	}
	return "handed to the kernel; the capture decides"
}

func setMark(mark int) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, mark)
}

func dialer(device string, timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: func(_, _ string, c syscall.RawConn) error {
		if device == "" {
			return nil
		}
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, device)
		}); err != nil {
			return err
		}
		return serr
	}}
}

func connectTCP(dst, device string) error {
	conn, err := dialer(device, time.Second).DialContext(context.Background(), "tcp4", dst)
	if err == nil {
		_ = conn.Close()
	}
	return err
}

func sendUDP(network, dst, device string) error {
	conn, err := dialer(device, 3*time.Second).DialContext(context.Background(), network, dst)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("piavpn-leak-probe"))
	return err
}

// sendPing uses an unprivileged ICMP socket (allowed by Docker's default
// ping_group_range), the way ping works without NET_RAW.
func sendPing(dst string) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()
	echo := []byte{8, 0, 0, 0, 0, 1, 0, 1} // type 8 (echo request); the kernel fills the checksum and id
	ip := net.ParseIP(dst).To4()
	return syscall.Sendto(fd, echo, 0, &syscall.SockaddrInet4{Addr: [4]byte(ip)})
}

func resolve(name string) ([]string, error) {
	r := &net.Resolver{PreferGo: true}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return r.LookupHost(ctx, name)
}

// otherResolver reports whether an answer came from a resolver other than
// piavpn's forwarder: anything but the fake's test answer, SERVFAIL, or no
// answer at all.
func otherResolver(answer string, err error) bool {
	if err != nil {
		var dnsErr *net.DNSError
		// Go's resolver reports SERVFAIL as a temporary error, and "no such
		// host" for NXDOMAIN, which only another resolver would answer.
		return errors.As(err, &dnsErr) && dnsErr.IsNotFound
	}
	return answer != fakepia.DNSTestAnswer && answer != "SERVFAIL"
}

// queryDNS asks server for fakepia.DNSTestName over network and returns
// the answer: its address, or the error code. Port 53 traffic is redirected
// to piavpn's forwarder, whatever the server.
func queryDNS(network, server string) (string, error) {
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), network, server)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	id := uint16(time.Now().UnixNano()) //nolint:gosec // a test query's ID
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(fakepia.DNSTestName + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	msg, err := q.Pack()
	if err != nil {
		return "", err
	}
	if network == "tcp" {
		msg = append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...) //nolint:gosec // a small query
	}
	if _, err := conn.Write(msg); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	answer := buf[:n]
	if network == "tcp" && len(answer) > 2 {
		answer = answer[2:]
	}
	var m dnsmessage.Message
	if err := m.Unpack(answer); err != nil {
		return "", fmt.Errorf("unreadable answer: %w", err)
	}
	if m.ID != id {
		return "", errors.New("an answer to another query")
	}
	switch m.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL", nil
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN", nil
	default:
		return m.RCode.String(), nil
	}
	var addrs []string
	for _, r := range m.Answers {
		if a, ok := r.Body.(*dnsmessage.AResource); ok {
			addrs = append(addrs, netip.AddrFrom4(a.A).String())
		}
	}
	return strings.Join(addrs, " "), nil
}

// gateway reads the default gateway (the Docker host) from /proc/net/route.
func gateway() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "172.17.0.1"
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) > 2 && fields[1] == "00000000" && fields[2] != "00000000" {
			var gw uint32
			if _, err := fmt.Sscanf(fields[2], "%x", &gw); err == nil {
				b := make([]byte, 4)
				binary.LittleEndian.PutUint32(b, gw)
				return net.IP(b).String()
			}
		}
	}
	return "172.17.0.1"
}

// serve answers every HTTP request with 200 on each port, like a WebUI would.
func serve(ports []string) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("qbittorrent stand-in\n"))
	})
	errs := make(chan error)
	for _, port := range ports {
		srv := &http.Server{Addr: ":" + port, ReadHeaderTimeout: 5 * time.Second, Handler: handler}
		go func() { errs <- srv.ListenAndServe() }()
	}
	fmt.Println(<-errs)
	os.Exit(1)
}

// dial opens a TCP connection to addr and closes it.
func dial(addr string) int {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(context.Background(), "tcp4", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = conn.Close()
	fmt.Println("connected")
	return 0
}

// request sends one request and prints the answer's body.
func request(method, url, body string) int {
	req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(body)) //nolint:gosec // a test tool; the URL is the test's own
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	c := http.Client{Timeout: 10 * time.Second}
	resp, err := c.Do(req) //nolint:gosec // a test tool; the URL is the test's own
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	fmt.Print(string(answer))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, resp.Status)
		return 1
	}
	return 0
}
