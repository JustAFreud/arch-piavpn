package netcfg

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/JustAFreud/arch-piavpn/internal/firewall"
)

type fakeLinks struct {
	link    netlink.Link
	addrs   []netlink.Addr
	routes  []netlink.Route
	failAdd error
}

func (f *fakeLinks) LinkByName(string) (netlink.Link, error) {
	if f.link == nil {
		return nil, netlink.LinkNotFoundError{}
	}
	return f.link, nil
}

func (f *fakeLinks) LinkAdd(l netlink.Link) error {
	if f.failAdd != nil {
		return f.failAdd
	}
	l.Attrs().Index = 7
	f.link = l
	return nil
}

func (f *fakeLinks) LinkSetMTU(l netlink.Link, mtu int) error { l.Attrs().MTU = mtu; return nil }

func (f *fakeLinks) LinkSetUp(l netlink.Link) error { l.Attrs().Flags |= net.FlagUp; return nil }

func (f *fakeLinks) AddrList(netlink.Link, int) ([]netlink.Addr, error) {
	return append([]netlink.Addr(nil), f.addrs...), nil
}

func (f *fakeLinks) AddrReplace(_ netlink.Link, a *netlink.Addr) error {
	for _, e := range f.addrs {
		if e.IP.Equal(a.IP) {
			return nil
		}
	}
	f.addrs = append(f.addrs, *a)
	return nil
}

func (f *fakeLinks) AddrDel(_ netlink.Link, a *netlink.Addr) error {
	for i, e := range f.addrs {
		if e.IP.Equal(a.IP) {
			f.addrs = append(f.addrs[:i], f.addrs[i+1:]...)
			return nil
		}
	}
	return errors.New("no such address")
}

func (f *fakeLinks) RouteReplace(r *netlink.Route) error { f.routes = append(f.routes, *r); return nil }

type fakeWG struct {
	cfg    *wgtypes.Config
	device wgtypes.Device
	err    error
}

func (f *fakeWG) Device(string) (*wgtypes.Device, error) { return &f.device, f.err }

func (f *fakeWG) ConfigureDevice(_ string, cfg wgtypes.Config) error {
	if f.err != nil {
		return f.err
	}
	f.cfg = &cfg
	return nil
}

func TestEnsureInterface(t *testing.T) {
	links := &fakeLinks{}
	tun := &Tunnel{Links: links, WG: &fakeWG{}}
	if err := tun.EnsureInterface(1420); err != nil {
		t.Fatal(err)
	}
	if links.link == nil || links.link.Type() != "wireguard" || links.link.Attrs().MTU != 1420 || links.link.Attrs().Flags&net.FlagUp == 0 {
		t.Fatalf("link = %+v", links.link)
	}
	if err := tun.EnsureInterface(1380); err != nil || links.link.Attrs().MTU != 1380 {
		t.Errorf("MTU change: %v, mtu %d", err, links.link.Attrs().MTU)
	}

	dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: Interface}}
	if err := (&Tunnel{Links: &fakeLinks{link: dummy}}).EnsureInterface(1420); err == nil || !strings.Contains(err.Error(), "not WireGuard") {
		t.Errorf("wg0 of another type: err = %v", err)
	}
	if err := (&Tunnel{Links: &fakeLinks{failAdd: errors.New("operation not supported")}}).EnsureInterface(1420); err == nil ||
		!strings.Contains(err.Error(), "wireguard kernel module") {
		t.Errorf("module missing: err = %v", err)
	}
}

func testPeer(t *testing.T, addr string) Peer {
	t.Helper()
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return Peer{
		PrivateKey: priv, PublicKey: priv.PublicKey(),
		Endpoint: netip.MustParseAddrPort("203.0.113.10:1337"), Address: netip.MustParseAddr(addr),
	}
}

// configured returns a tunnel already configured with a test peer.
func configured(t *testing.T) (*Tunnel, *fakeLinks, *fakeWG, Peer) {
	t.Helper()
	links, wg := &fakeLinks{}, &fakeWG{}
	tun := &Tunnel{Links: links, WG: wg}
	if err := tun.EnsureInterface(1420); err != nil {
		t.Fatal(err)
	}
	p := testPeer(t, "10.13.1.2")
	if err := tun.Configure(p); err != nil {
		t.Fatal(err)
	}
	return tun, links, wg, p
}

func TestConfigure(t *testing.T) {
	_, links, wg, p := configured(t)
	c := wg.cfg
	if c == nil || *c.PrivateKey != p.PrivateKey || *c.FirewallMark != firewall.MarkWireGuard || !c.ReplacePeers || len(c.Peers) != 1 {
		t.Fatalf("config = %+v", c)
	}
	peer := c.Peers[0]
	if peer.PublicKey != p.PublicKey || peer.Endpoint.String() != "203.0.113.10:1337" || *peer.PersistentKeepaliveInterval != keepalive {
		t.Errorf("peer = %+v", peer)
	}
	if len(peer.AllowedIPs) != 1 || peer.AllowedIPs[0].String() != "0.0.0.0/0" {
		t.Errorf("allowed IPs = %v, want everything", peer.AllowedIPs)
	}
	r := links.routes[len(links.routes)-1]
	if r.Table != TunnelTable || r.LinkIndex != 7 || r.Dst.String() != "0.0.0.0/0" {
		t.Errorf("route = %+v", r)
	}
}

// A new server brings a new address; the old one must go.
func TestConfigureReplacesTheAddress(t *testing.T) {
	tun, links, _, _ := configured(t)
	if err := tun.Configure(testPeer(t, "10.20.0.9")); err != nil {
		t.Fatal(err)
	}
	if len(links.addrs) != 1 || links.addrs[0].IP.String() != "10.20.0.9" {
		t.Errorf("addresses = %v, want only 10.20.0.9", links.addrs)
	}
}

func TestConfigureErrors(t *testing.T) {
	tun, _, wg, _ := configured(t)
	bad := testPeer(t, "10.13.1.2")
	bad.Endpoint = netip.MustParseAddrPort("[2001:db8::1]:1337")
	if err := tun.Configure(bad); err == nil {
		t.Error("IPv6 endpoint accepted")
	}
	wg.err = errors.New("no such device")
	if err := tun.Configure(testPeer(t, "10.13.1.2")); err == nil {
		t.Error("ConfigureDevice failure not reported")
	}
}

func TestDeconfigureAndStatus(t *testing.T) {
	wg := &fakeWG{}
	tun := &Tunnel{Links: &fakeLinks{}, WG: wg}
	if err := tun.Deconfigure(); err != nil {
		t.Fatal(err)
	}
	if !wg.cfg.ReplacePeers || len(wg.cfg.Peers) != 0 || wg.cfg.PrivateKey != nil {
		t.Errorf("deconfigure sent %+v, want only ReplacePeers", wg.cfg)
	}
	if s, err := tun.Status(); err != nil || s.HasPeer {
		t.Errorf("no peer: %+v, %v", s, err)
	}
	hs := time.Now().Add(-time.Minute)
	wg.device.Peers = []wgtypes.Peer{{
		Endpoint:          net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[::ffff:203.0.113.10]:1337")),
		LastHandshakeTime: hs, ReceiveBytes: 10, TransmitBytes: 20,
	}}
	s, err := tun.Status()
	if err != nil || !s.HasPeer || s.Endpoint != netip.MustParseAddrPort("203.0.113.10:1337") || !s.LastHandshake.Equal(hs) || s.RxBytes != 10 {
		t.Errorf("status = %+v, %v", s, err)
	}
	wg.err = errors.New("gone")
	if _, err := tun.Status(); err == nil {
		t.Error("Device failure not reported")
	}
	if err := tun.Deconfigure(); err == nil {
		t.Error("ConfigureDevice failure not reported")
	}
}
