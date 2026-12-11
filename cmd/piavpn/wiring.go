package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"github.com/JustAFreud/arch-piavpn/assets"
	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/portforward"
	"github.com/JustAFreud/arch-piavpn/internal/state"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

// On the /state volume, so they survive restarts: the signed server list
// as PIA sent it, and everything else piavpn remembers (internal/state).
var (
	serverListCache = "/state/serverlist"
	stateFile       = "/state/state.json"
)

// testBuild is set in fakepia test builds (fakepia_build.go).
var testBuild = false

// tunnelRunner keeps the tunnel up until ctx ends (supervisor.Supervisor).
type tunnelRunner interface{ Run(ctx context.Context) }

// piaTarget is who piavpn trusts as PIA: the real one, from the embedded
// anchors, except in test builds (see fakepia_build.go).
type piaTarget struct {
	tokenURL, listURL string
	ca                *x509.CertPool // PIA's own CA, for addKey
	listKey           *rsa.PublicKey
	publicRoots       *x509.CertPool // nil: the system's roots
}

var loadTarget = func() (piaTarget, error) {
	ca, err := assets.PIACAPool()
	if err != nil {
		return piaTarget{}, err
	}
	key, err := assets.RegionsKey()
	if err != nil {
		return piaTarget{}, err
	}
	return piaTarget{tokenURL: pia.TokenURL, listURL: pia.ServerListURL, ca: ca, listKey: key}, nil
}

// newTunnelRunner builds the supervisor with the real tunnel, PIA client and
// firewall. Tests replace it.
var newTunnelRunner = func(cfg *config.Config, base firewall.Spec, fw supervisor.Firewall, log *slog.Logger) (tunnelRunner, error) {
	target, err := loadTarget()
	if err != nil {
		return nil, fmt.Errorf("loading PIA's trust anchors: %w", err)
	}
	wg, err := netcfg.OpenWGDevices()
	if err != nil {
		return nil, fmt.Errorf("opening WireGuard's control interface: %w", err)
	}

	// piavpn's own calls while the tunnel is down: names through DoH, and
	// every socket marked so the firewall's bootstrap exception applies.
	store := &state.Store{Path: stateFile}
	if _, err := store.Load(); err != nil {
		log.Warn("ignoring the state file; it is rebuilt as piavpn runs", "err", err)
	}
	dial := pia.MarkedDialer(firewall.MarkBootstrap)
	var sup *supervisor.Supervisor // set below, before anything calls allow
	allow := func(ips []netip.Addr) error { return sup.AllowBootstrap(ips) }
	resolver := &pia.CachedResolver{
		Resolver: &pia.DoHResolver{Upstreams: cfg.DNS.BootstrapUpstreams(), Dial: allowing(dial, allow), Roots: target.publicRoots},
		State:    store,
	}
	hc := pia.BootstrapHTTP(resolver, dial, target.publicRoots, allow)

	service := &pia.Service{
		HTTP:    hc,
		ListURL: target.listURL,
		ListKey: target.listKey,
		Cache:   pia.ListCache{Path: serverListCache, MaxAge: pia.DefaultListMaxAge},
		Tokens:  &pia.TokenSource{HTTP: hc, URL: target.tokenURL, Username: cfg.PIA.Username, Password: cfg.PIA.Password, State: store},
		AddKeys: &pia.AddKeyClient{Dial: dial, CA: target.ca, PublicRoots: target.publicRoots},
	}
	tunnel := &netcfg.Tunnel{Links: netcfg.SystemLinks{}, WG: wg}

	var pf supervisor.PortForwarder // stays nil (off) unless enabled
	if cfg.PIA.PortForwarding {
		pf = &portforward.Manager{
			// Unmarked: these calls go to the server through the tunnel.
			API:      &pia.PortForwardClient{Dial: (&net.Dialer{}).DialContext, CA: target.ca, PublicRoots: target.publicRoots},
			Tokens:   service,
			State:    store,
			Reserved: reservedPorts(cfg),
			Log:      log,
		}
	}
	sup = supervisor.New(cfg, base, fw, tunnel, service, pf, log, func(st supervisor.Status) { publishStatus(log, st) })
	return sup, nil
}

// allowing wraps dial so each address is added to the firewall's bootstrap
// set first. The DoH servers are in that set only while connecting, but a
// lookup can also come later (a token renewed for port forwarding).
func allowing(dial pia.DialFunc, allow func([]netip.Addr) error) pia.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, err
		}
		if err := allow([]netip.Addr{ap.Addr()}); err != nil {
			return nil, err
		}
		return dial(ctx, network, addr)
	}
}

// reservedPorts are in use inside the namespace, so never forwarded: the
// WebUI, the control API and the inbound ports.
func reservedPorts(cfg *config.Config) []uint16 {
	return append([]uint16{cfg.Network.WebUIPort, config.ControlAPIPort}, cfg.Network.InboundPorts...)
}
