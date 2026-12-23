// Command fakepia runs a fake PIA in a container, for end-to-end tests: the
// web API and DoH on :443, addKey on :1337, and a real WireGuard server on
// UDP 1337. It is listed as four servers per region, and each server-list
// fetch names two, as PIA's rotating list does. Port forwarding is on
// :19999 of the server's address and answers only callers inside the tunnel
// (10.13.0.0/16). The tunnel address (10.13.128.1) answers on :80 with the
// caller's address: proof that a request came through the tunnel. Plain DNS
// is on :53 of every address (10.13.128.1 is the resolver addKey names), and
// answers from the same records as DoH; each query is logged with its
// sender.
//
// It needs NET_ADMIN and the host's wireguard module. Settings (environment):
//
//	FAKEPIA_IP            the fake's "public" address (198.51.100.10), added to its
//	                      loopback; the test host routes it via this container, so
//	                      the gateway reaches it through the Docker host, like PIA.
//	                      Its servers and DoH are there.
//	FAKEPIA_WEB_IP        the web API's address (198.51.100.11), routed the same way;
//	                      separate, as PIA's web API and DoH servers are
//	FAKEPIA_TOKEN_STATUS  the token API answers this HTTP status (0: normally)
//	FAKEPIA_REGIONS       region ids (uk,nl)
//	FAKEPIA_FAIL_REGIONS  regions whose addKey fails with 503 (none)
//	FAKEPIA_USER/_PASS    the accepted credentials (the test stack's)
//	FAKEPIA_ANCHORS       where to write the trust anchors for piavpn (/anchors)
//	FAKEPIA_KEYS          a directory to keep the fake's keys in, so that they
//	                      survive a new container (unset: new keys each time)
//
// "fakepia fail REGIONS" changes the failing regions of the running fake
// ("" for none), for tests that break PIA after the tunnel is up;
// "fakepia token-status N" the token API's answer (0: normally).
// "fakepia tokens" prints how many tokens the fake has issued.
// "fakepia pf SETTING VALUE" breaks port forwarding the same way:
//
//	signature-status N   getSignature answers HTTP N (0: normally)
//	bind-status N        bindPort answers HTTP N (0: normally)
//	refuse MESSAGE       bindPort refuses with MESSAGE ("": normally)
//	lifetime DURATION    lifetime of new ports (default 1440h)
//	next-port N          the next new port is N
//
// They talk to a control port on the container's loopback only.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/JustAFreud/arch-piavpn/test/fakepia"
)

const (
	wgName      = "wgfake"
	tunnelIP    = "10.13.128.1"
	controlAddr = "127.0.0.1:8001"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "fail" {
		if err := postControl("/fail", url.Values{"regions": {os.Args[2]}}); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "token-status" {
		if err := postControl("/token", url.Values{"status": {os.Args[2]}}); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "tokens" {
		n, err := getControl("/tokens")
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(n)
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "pf" {
		if err := postControl("/pf", url.Values{"setting": {os.Args[2]}, "value": {os.Args[3]}}); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// postControl sends one request to the running fake's control port.
func postControl(path string, form url.Values) error {
	resp, err := http.PostForm("http://"+controlAddr+path, form) //nolint:noctx // a one-shot test command
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("control port: %s", resp.Status)
	}
	return nil
}

// getControl reads one answer from the running fake's control port.
func getControl(path string) (string, error) {
	resp, err := http.Get("http://" + controlAddr + path) //nolint:noctx // a one-shot test command
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("control port: %s", resp.Status)
	}
	return strings.TrimSpace(string(body)), nil
}

// httpStatus reads a status for the fake to answer with; 0 means normally.
func httpStatus(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 599 {
		return 0, fmt.Errorf("%q is not an HTTP status (or 0)", s)
	}
	return n, nil
}

// regionID is what a PIA region id looks like.
var regionID = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// control serves postControl's requests.
func control(p *fakepia.PIA) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /fail", func(w http.ResponseWriter, r *http.Request) {
		ids := list(r.FormValue("regions"))
		for _, id := range ids {
			if !regionID.MatchString(id) {
				http.Error(w, "not a region id", http.StatusBadRequest)
				return
			}
		}
		p.Lock()
		p.FailRegions = map[string]bool{}
		for _, id := range ids {
			p.FailRegions[id] = true
		}
		p.Unlock()
		log.Printf("failing regions now %q", ids)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		status, err := httpStatus(r.FormValue("status"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p.Lock()
		p.TokenStatus = status
		p.Unlock()
		log.Printf("the token API now answers %d (0: normally)", status) //nolint:gosec // a number, checked by httpStatus
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /tokens", func(w http.ResponseWriter, _ *http.Request) {
		p.Lock()
		n := len(p.Tokens)
		p.Unlock()
		_, _ = fmt.Fprintln(w, n)
	})
	mux.HandleFunc("POST /pf", func(w http.ResponseWriter, r *http.Request) {
		setting, value := r.FormValue("setting"), r.FormValue("value")
		p.Lock()
		err := setPF(p, setting, value)
		p.Unlock()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		log.Printf("port forwarding: %q = %q", setting, value) //nolint:gosec // both quoted, and setting is a known name
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// setPF changes one port-forwarding setting; p must be locked.
func setPF(p *fakepia.PIA, setting, value string) error {
	var err error
	switch setting {
	case "signature-status":
		p.SignatureStatus, err = httpStatus(value)
	case "bind-status":
		p.BindStatus, err = httpStatus(value)
	case "refuse":
		if len(value) > 100 || strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r > '~' }) {
			return errors.New("refuse needs a short printable message")
		}
		p.BindRefusal = value
	case "lifetime":
		p.PFLifetime, err = time.ParseDuration(value)
	case "next-port":
		n, perr := strconv.ParseUint(value, 10, 16) // parsed to 16 bits: no narrowing conversion
		if perr != nil {
			return errors.New("next-port needs a number from 0 to 65535")
		}
		p.NextPort = uint16(n)
	default:
		return fmt.Errorf("unknown setting %q", setting)
	}
	return err
}

func run() error {
	publicIP, webIP := env("FAKEPIA_IP", "198.51.100.10"), env("FAKEPIA_WEB_IP", "198.51.100.11")
	for _, ip := range []string{publicIP, webIP} {
		if err := addLocalAddress(ip); err != nil {
			return fmt.Errorf("adding %s: %w", ip, err)
		}
	}
	wg, priv, err := startWireGuard()
	if err != nil {
		return fmt.Errorf("WireGuard server: %w", err)
	}
	var mu sync.Mutex
	next := netip.MustParseAddr("10.13.1.2")
	addPeer := func(pub string) (string, string, error) {
		key, err := wgtypes.ParseKey(pub)
		if err != nil {
			return "", "", err
		}
		mu.Lock()
		ip := next
		next = nextPeerAddr(next)
		mu.Unlock()
		err = wg.ConfigureDevice(wgName, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
			PublicKey: key, ReplaceAllowedIPs: true,
			AllowedIPs: []net.IPNet{{IP: ip.AsSlice(), Mask: net.CIDRMask(32, 32)}},
		}}})
		log.Printf("addKey: peer %s gets %s (err %v)", pub, ip, err)
		return ip.String(), priv.PublicKey().String(), err
	}

	p, err := fakepia.Build(fakepia.Options{
		Username: env("FAKEPIA_USER", "p0000000"), Password: env("FAKEPIA_PASS", "not-a-real-password"),
		ServerIP: publicIP, WebIP: webIP, Regions: list(env("FAKEPIA_REGIONS", "uk,nl")), AddPeer: addPeer, RotateServers: true,
		KeyDir: os.Getenv("FAKEPIA_KEYS"),
	})
	if err != nil {
		return err
	}
	for _, r := range list(os.Getenv("FAKEPIA_FAIL_REGIONS")) {
		p.FailRegions[r] = true
	}
	if p.TokenStatus, err = httpStatus(env("FAKEPIA_TOKEN_STATUS", "0")); err != nil {
		return fmt.Errorf("FAKEPIA_TOKEN_STATUS: %w", err)
	}
	p.PFFrom = netip.MustParsePrefix(tunnelIP + "/16").Masked()
	p.Logf = log.Printf

	servers := []*http.Server{
		{Addr: ":443", Handler: p.WebHandler(), TLSConfig: p.WebTLS()},
		{Addr: ":1337", Handler: p.WGHandler(), TLSConfig: p.WGTLS()},
		{Addr: tunnelIP + ":80", Handler: http.HandlerFunc(whoami)},
		{Addr: publicIP + ":19999", Handler: p.PFHandler(), TLSConfig: p.WGTLS()},
		{Addr: controlAddr, Handler: control(p)},
	}
	errs := make(chan error, len(servers)+3)
	go func() { errs <- serveDNSUDP(p, publicIP) }()
	go func() { errs <- serveDNSUDP(p, tunnelIP) }()
	go func() { errs <- serveDNSTCP(p) }()
	for _, srv := range servers {
		srv.ReadHeaderTimeout = 10 * time.Second
		go func() {
			if srv.TLSConfig != nil {
				errs <- srv.ListenAndServeTLS("", "")
			} else {
				errs <- srv.ListenAndServe()
			}
		}()
	}
	time.Sleep(500 * time.Millisecond) // let the listeners start before announcing the anchors
	if err := p.WriteAnchors(env("FAKEPIA_ANCHORS", "/anchors")); err != nil {
		return fmt.Errorf("writing the anchors: %w", err)
	}
	log.Printf("fakepia ready: regions %v, failing %v", list(env("FAKEPIA_REGIONS", "uk,nl")), list(os.Getenv("FAKEPIA_FAIL_REGIONS")))
	return <-errs
}

// serveDNSUDP and serveDNSTCP answer plain DNS on :53: the public address
// and the tunnel one. UDP has a socket per address, so each answer comes
// from the address the query went to (a socket on every address would
// answer from whichever the route picks, and clients drop such answers).
func serveDNSUDP(p *fakepia.PIA, ip string) error {
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp4", net.JoinHostPort(ip, "53"))
	if err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if answer, err := p.AnswerDNS(buf[:n], "udp", from.String()); err == nil {
			_, _ = pc.WriteTo(answer, from)
		}
	}
}

func serveDNSTCP(p *fakepia.PIA) error {
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", ":53")
	if err != nil {
		return err
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err != nil {
				return
			}
			query := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(c, query); err != nil {
				return
			}
			answer, err := p.AnswerDNS(query, "tcp", c.RemoteAddr().String())
			if err != nil {
				return
			}
			_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...)) //nolint:gosec // a DNS answer is small
		}()
	}
}

// whoami answers with the caller's address. Reached at 10.13.128.1, it
// proves the request came through the tunnel, from the client's tunnel address.
func whoami(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	w.Header().Set("Content-Type", "text/plain")
	_, _ = fmt.Fprintln(w, host) //nolint:gosec // an IP address from the kernel, served as plain text
}

// addLocalAddress puts ip on the loopback interface, so this container
// answers for it.
func addLocalAddress(ip string) error {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return err
	}
	addr, err := netlink.ParseAddr(ip + "/32")
	if err != nil {
		return err
	}
	return netlink.AddrReplace(lo, addr)
}

// nextPeerAddr returns the tunnel address addKey hands out after ip: the next
// one in 10.13.0.0/16, skipping the server's and the subnet's first and last,
// and starting again at the bottom after 10.13.255.254. An address comes
// round again only after 65,531 keys, and WireGuard then moves it to the new
// peer. (A counter that stopped at 10.13.1.255 failed every addKey after 254
// keys, which the nightly soak test reaches in about five hours.)
func nextPeerAddr(ip netip.Addr) netip.Addr {
	subnet := netip.MustParsePrefix(tunnelIP + "/16").Masked()
	first, last := subnet.Addr(), netip.MustParseAddr("10.13.255.255")
	for {
		ip = ip.Next()
		if !subnet.Contains(ip) {
			ip = first
		}
		if ip != first && ip != last && ip.String() != tunnelIP {
			return ip
		}
	}
}

// startWireGuard creates the server interface: UDP 1337, tunnel address
// 10.13.128.1/16, peers added by addKey.
func startWireGuard() (*wgctrl.Client, wgtypes.Key, error) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, priv, err
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = wgName
	link := &netlink.Wireguard{LinkAttrs: attrs}
	if err := netlink.LinkAdd(link); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, priv, err
	}
	wg, err := wgctrl.New()
	if err != nil {
		return nil, priv, err
	}
	port := 1337
	if err := wg.ConfigureDevice(wgName, wgtypes.Config{PrivateKey: &priv, ListenPort: &port}); err != nil {
		return nil, priv, err
	}
	addr, err := netlink.ParseAddr(tunnelIP + "/16")
	if err != nil {
		return nil, priv, err
	}
	if err := netlink.AddrReplace(link, addr); err != nil {
		return nil, priv, err
	}
	return wg, priv, netlink.LinkSetUp(link)
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func list(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
