package netcfg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/JustAFreud/arch-piavpn/internal/firewall"
)

// Interface is the tunnel's network interface. It is created once and kept
// for the container's whole life: a reconnect only swaps the peer, so
// programs bound to it (qBittorrent) keep working.
const Interface = "wg0"

// keepalive keeps NAT mappings open and detects a dead server quickly.
const keepalive = 25 * time.Second

// Links is the netlink subset for the tunnel interface.
type Links interface {
	LinkByName(name string) (netlink.Link, error)
	LinkAdd(link netlink.Link) error
	LinkSetMTU(link netlink.Link, mtu int) error
	LinkSetUp(link netlink.Link) error
	AddrList(link netlink.Link, family int) ([]netlink.Addr, error)
	AddrReplace(link netlink.Link, addr *netlink.Addr) error
	AddrDel(link netlink.Link, addr *netlink.Addr) error
	RouteReplace(route *netlink.Route) error
}

// WGDevices is the wgctrl subset piavpn uses.
type WGDevices interface {
	Device(name string) (*wgtypes.Device, error)
	ConfigureDevice(name string, cfg wgtypes.Config) error
}

// SystemLinks is the real netlink.
type SystemLinks struct{}

// LinkByName implements Links.
func (SystemLinks) LinkByName(n string) (netlink.Link, error) { return netlink.LinkByName(n) }

// LinkAdd implements Links.
func (SystemLinks) LinkAdd(l netlink.Link) error { return netlink.LinkAdd(l) }

// LinkSetMTU implements Links.
func (SystemLinks) LinkSetMTU(l netlink.Link, mtu int) error { return netlink.LinkSetMTU(l, mtu) }

// LinkSetUp implements Links.
func (SystemLinks) LinkSetUp(l netlink.Link) error { return netlink.LinkSetUp(l) }

// AddrList implements Links.
func (SystemLinks) AddrList(l netlink.Link, f int) ([]netlink.Addr, error) {
	return netlink.AddrList(l, f)
}

// AddrReplace implements Links.
func (SystemLinks) AddrReplace(l netlink.Link, a *netlink.Addr) error {
	return netlink.AddrReplace(l, a)
}

// AddrDel implements Links.
func (SystemLinks) AddrDel(l netlink.Link, a *netlink.Addr) error { return netlink.AddrDel(l, a) }

// RouteReplace implements Links.
func (SystemLinks) RouteReplace(r *netlink.Route) error { return netlink.RouteReplace(r) }

// OpenWGDevices opens the kernel's WireGuard control interface.
func OpenWGDevices() (*wgctrl.Client, error) { return wgctrl.New() }

// Peer is one server to connect to.
type Peer struct {
	PrivateKey wgtypes.Key    // ours, generated per connection and never stored
	PublicKey  wgtypes.Key    // the server's
	Endpoint   netip.AddrPort // the server's WireGuard address
	Address    netip.Addr     // ours inside the tunnel
}

// Tunnel manages the wg0 interface.
type Tunnel struct {
	Links Links
	WG    WGDevices
}

// EnsureInterface creates wg0 if it is missing and brings it up with the
// given MTU. It is safe to call repeatedly.
func (t *Tunnel) EnsureInterface(mtu int) error {
	link, err := t.Links.LinkByName(Interface)
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		attrs := netlink.NewLinkAttrs()
		attrs.Name, attrs.MTU = Interface, mtu
		if err := t.Links.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs}); err != nil {
			return fmt.Errorf("creating %s (is the wireguard kernel module loaded on the host?): %w", Interface, err)
		}
		link, err = t.Links.LinkByName(Interface)
	}
	if err != nil {
		return fmt.Errorf("finding %s: %w", Interface, err)
	}
	if link.Type() != "wireguard" {
		return fmt.Errorf("%s exists but is a %s interface, not WireGuard", Interface, link.Type())
	}
	if link.Attrs().MTU != mtu {
		if err := t.Links.LinkSetMTU(link, mtu); err != nil {
			return fmt.Errorf("setting the MTU of %s: %w", Interface, err)
		}
	}
	if err := t.Links.LinkSetUp(link); err != nil {
		return fmt.Errorf("bringing %s up: %w", Interface, err)
	}
	return nil
}

// Configure points the tunnel at a server: it replaces the key, the peer and
// the address, and routes the tunnel table through wg0. WireGuard's own
// packets carry the WireGuard mark, which the firewall lets out to the
// endpoint only.
func (t *Tunnel) Configure(p Peer) error {
	if !p.Endpoint.Addr().Is4() || !p.Address.Is4() {
		return errors.New("tunnel addresses must be IPv4")
	}
	keepaliveCopy := keepalive
	mark := firewall.MarkWireGuard
	err := t.WG.ConfigureDevice(Interface, wgtypes.Config{
		PrivateKey:   &p.PrivateKey,
		FirewallMark: &mark,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   p.PublicKey,
			Endpoint:                    net.UDPAddrFromAddrPort(p.Endpoint),
			AllowedIPs:                  []net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}},
			PersistentKeepaliveInterval: &keepaliveCopy,
			ReplaceAllowedIPs:           true,
		}},
	})
	if err != nil {
		return fmt.Errorf("configuring %s: %w", Interface, err)
	}
	link, err := t.Links.LinkByName(Interface)
	if err != nil {
		return fmt.Errorf("finding %s: %w", Interface, err)
	}
	if err := t.setAddress(link, p.Address); err != nil {
		return err
	}
	// The tunnel table's working route; the unreachable route (metric 4096)
	// takes over if this one is ever removed.
	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Table:     TunnelTable,
		Dst:       &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
		Scope:     netlink.SCOPE_LINK,
	}
	if err := t.Links.RouteReplace(route); err != nil {
		return fmt.Errorf("routing table %d through %s: %w", TunnelTable, Interface, err)
	}
	return nil
}

// setAddress makes addr the interface's only IPv4 address.
func (t *Tunnel) setAddress(link netlink.Link, addr netip.Addr) error {
	want := &netlink.Addr{IPNet: &net.IPNet{IP: addr.AsSlice(), Mask: net.CIDRMask(32, 32)}}
	if err := t.Links.AddrReplace(link, want); err != nil {
		return fmt.Errorf("setting the address of %s: %w", Interface, err)
	}
	existing, err := t.Links.AddrList(link, unix.AF_INET)
	if err != nil {
		return fmt.Errorf("listing the addresses of %s: %w", Interface, err)
	}
	for _, a := range existing {
		if !a.IP.Equal(want.IP) {
			if err := t.Links.AddrDel(link, &a); err != nil {
				return fmt.Errorf("removing the old address %s from %s: %w", a.IP, Interface, err)
			}
		}
	}
	return nil
}

// Deconfigure removes the peer, so nothing can pass through the tunnel. The
// interface, its address and route stay: traffic to wg0 is simply dropped.
func (t *Tunnel) Deconfigure() error {
	if err := t.WG.ConfigureDevice(Interface, wgtypes.Config{ReplacePeers: true}); err != nil {
		return fmt.Errorf("removing the peer from %s: %w", Interface, err)
	}
	return nil
}

// Status is the tunnel's current state as WireGuard reports it.
type Status struct {
	HasPeer       bool
	Endpoint      netip.AddrPort
	LastHandshake time.Time // zero if there has been none
	RxBytes       int64
	TxBytes       int64
}

// Status reads the tunnel's peer and its last handshake.
func (t *Tunnel) Status() (Status, error) {
	dev, err := t.WG.Device(Interface)
	if err != nil {
		return Status{}, fmt.Errorf("reading %s: %w", Interface, err)
	}
	if len(dev.Peers) == 0 {
		return Status{}, nil
	}
	p := dev.Peers[0]
	s := Status{HasPeer: true, LastHandshake: p.LastHandshakeTime, RxBytes: p.ReceiveBytes, TxBytes: p.TransmitBytes}
	if p.Endpoint != nil {
		ap := p.Endpoint.AddrPort()
		s.Endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return s, nil
}
