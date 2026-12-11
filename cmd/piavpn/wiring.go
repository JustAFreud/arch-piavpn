package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/JustAFreud/arch-piavpn/assets"
	"github.com/JustAFreud/arch-piavpn/internal/api"
	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/dns"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/portforward"
	"github.com/JustAFreud/arch-piavpn/internal/qbit"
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
	publicRoots       *x509.CertPool    // nil: the system's roots
	bootstrapDoH      []config.Upstream // nil: from the DNS settings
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
		Resolver: &pia.DoHResolver{Upstreams: bootstrapUpstreams(cfg, target), Dial: allowing(dial, allow), Roots: target.publicRoots},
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
	control := &api.Server{
		Gateway: sup,
		ServerList: func(ctx context.Context) (*pia.ServerList, error) {
			list, _, err := service.ServerList(ctx)
			if errors.Is(err, pia.ErrCacheNotSaved) {
				err = nil // the list itself is fine
			}
			return list, err
		},
		Configured: cfg.PIA.Regions,
		Username:   cfg.ControlAPI.Username,
		Password:   cfg.ControlAPI.Password,
		Log:        log,
	}
	g := &gateway{tunnel: sup, control: control, resolver: newResolver(cfg, sup, target.publicRoots, log), log: log}
	sup.WatchDNS(g.resolver.FailingFor) // DNS failing through a server is a reason to leave it
	if cfg.QBit.Push {
		g.pusher = newPusher(cfg, sup, log)
	}
	return g, nil
}

// newPusher sets qBittorrent's listening port to the forwarded port, through
// its WebUI on the namespace's loopback.
func newPusher(cfg *config.Config, sup *supervisor.Supervisor, log *slog.Logger) *qbit.Pusher {
	return &qbit.Pusher{
		Client: &qbit.Client{BaseURL: fmt.Sprintf("http://127.0.0.1:%d", cfg.Network.WebUIPort), APIKey: cfg.QBit.APIKey},
		Port: func() uint16 {
			if st := sup.Status(); st.State == supervisor.Connected && st.Port != nil {
				return st.Port.Port
			}
			return 0
		},
		Log: log,
	}
}

// bootstrapUpstreams are the DoH servers for piavpn's own lookups while the
// tunnel is down: the DNS provider's, whatever DNS_MODE is.
func bootstrapUpstreams(cfg *config.Config, target piaTarget) []config.Upstream {
	if target.bootstrapDoH != nil {
		return target.bootstrapDoH
	}
	return cfg.DNS.BootstrapUpstreams()
}

// newResolver builds the namespace's DNS forwarder for DNS_MODE. Its
// sockets carry the DNS mark: past the port-53 redirect, into the tunnel.
func newResolver(cfg *config.Config, sup *supervisor.Supervisor, roots *x509.CertPool, log *slog.Logger) *dns.Forwarder {
	dial := dns.DialFunc(pia.MarkedDialer(firewall.MarkDNS))
	var upstream dns.Upstream
	switch cfg.DNS.Mode {
	case config.DNSModeDoH:
		upstream = &dns.DoH{Upstreams: cfg.DNS.Upstreams, Dial: dial, Roots: roots}
	case config.DNSModePlain:
		var servers []netip.Addr
		for _, u := range cfg.DNS.Upstreams {
			servers = append(servers, u.Addr)
		}
		upstream = &dns.Plain{Servers: func() []netip.Addr { return servers }, Dial: dial}
	default: // PIA's resolvers, which come with each connection
		upstream = &dns.Plain{Servers: func() []netip.Addr { return sup.Status().DNS }, Dial: dial}
	}
	return &dns.Forwarder{
		Upstream: upstream,
		Tunnel: func() dns.Tunnel {
			st := sup.Status()
			return dns.Tunnel{Up: st.State == supervisor.Connected, ID: st.PeerIP.String()}
		},
		Log: log,
	}
}

// gateway runs the tunnel together with the namespace's DNS forwarder and
// the two control interfaces: the control API for qBittorrent and the
// command socket for the CLI.
type gateway struct {
	tunnel   tunnelRunner
	control  *api.Server
	resolver *dns.Forwarder
	pusher   *qbit.Pusher // nil unless QBT_PUSH
	log      *slog.Logger
}

// dnsAddr is where the namespace's resolver listens: the vpn service sets
// dns: 127.0.0.1, and the firewall redirects other port-53 traffic here.
const dnsAddr = "127.0.0.1:53"

func (g *gateway) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { g.resolver.ListenAndServe(ctx, dnsAddr) })
	if g.pusher != nil {
		wg.Go(func() { g.pusher.Run(ctx) })
	}
	wg.Go(func() {
		api.Serve(ctx, "control API", listenControlAPI, g.control.ControlAPI(), api.ControlAPILimits, g.log)
	})
	wg.Go(func() {
		listen := func() (net.Listener, error) { return api.ListenSocket(socketPath) }
		api.Serve(ctx, "command socket", listen, g.control.Commands(), api.CommandLimits, g.log)
	})
	g.tunnel.Run(ctx)
	wg.Wait()
}

// listenControlAPI listens on loopback only: the API is for processes in
// this network namespace (qBittorrent), never for the LAN or the tunnel.
var listenControlAPI = func() (net.Listener, error) {
	return net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(config.ControlAPIPort)))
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
