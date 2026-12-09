// Package supervisor keeps the tunnel up: it connects to the first working
// region, watches the handshake, reconnects and fails over, and backs off
// when PIA is unreachable. All of it is one state machine (Run).
//
// It never opens the network by itself: the firewall lets the tunnel out to
// one endpoint only, and bootstrap traffic only to the addresses it needs.
package supervisor

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
)

// State is where the supervisor is. The values appear in logs and the status.
type State string

// The states. ConfigError is set by the daemon, never by Run.
const (
	Init         State = "INIT"
	Connecting   State = "CONNECTING"
	Connected    State = "CONNECTED"
	Reconnecting State = "RECONNECTING"
	Stopped      State = "STOPPED"
	AuthFailed   State = "AUTH_FAILED"
	ConfigError  State = "CONFIG_ERROR"
)

// Timing. Variables so tests can shorten them.
var (
	handshakeTimeout = 20 * time.Second // after configuring, a handshake must follow
	checkInterval    = 15 * time.Second // how often a connected tunnel is checked
	// A healthy tunnel handshakes at least every ~2 minutes (WireGuard rekeys
	// after 120 s while packets flow, and the keepalive keeps them flowing).
	staleHandshake = 180 * time.Second
	backoffMin     = 30 * time.Second
	backoffMax     = 15 * time.Minute
	authRetryMin   = 30 * time.Minute // slow, so a wrong password cannot lock the account
	authRetryMax   = 60 * time.Minute
)

// Firewall applies a firewall spec atomically.
type Firewall interface {
	Apply(ctx context.Context, spec firewall.Spec) error
}

// Tunnel is the wg0 interface (netcfg.Tunnel).
type Tunnel interface {
	EnsureInterface(mtu int) error
	Configure(p netcfg.Peer) error
	Deconfigure() error
	Status() (netcfg.Status, error)
}

// PIA is the provider (pia.Service).
type PIA interface {
	ServerList(ctx context.Context) (list *pia.ServerList, fromCache bool, err error)
	Token(ctx context.Context) (config.Secret, error)
	InvalidateToken()
	AddKey(ctx context.Context, r pia.Region, s pia.Server, token config.Secret, pub pia.Key) (*pia.Peer, error)
}

// Status is a snapshot for logs, the health check and the API.
type Status struct {
	State     State          `json:"state"`
	Since     time.Time      `json:"since"`
	Region    string         `json:"region,omitempty"`
	Server    string         `json:"server,omitempty"` // the server's certificate name
	Endpoint  netip.AddrPort `json:"endpoint,omitzero"`
	PeerIP    netip.Addr     `json:"peer_ip,omitzero"`
	ServerVIP netip.Addr     `json:"server_vip,omitzero"`
	TLSMode   string         `json:"tls_mode,omitempty"`
	LastError string         `json:"last_error,omitempty"`
}

type command int

const (
	cmdReconnect command = iota + 1
	cmdStop
	cmdStart
)

// Supervisor runs the state machine. Create it with New.
type Supervisor struct {
	cfg      *config.Config
	firewall Firewall
	tunnel   Tunnel
	pia      PIA
	log      *slog.Logger
	onStatus func(Status)
	after    func(time.Duration) <-chan time.Time
	now      func() time.Time

	cmds   chan command
	failed int // consecutive rounds in which every region failed
	next   int // index into the usable regions for the next attempt
	staleN int // consecutive stale handshake checks
	status Status
	specMu sync.Mutex
	spec   firewall.Spec
}

// New returns a supervisor; base is the firewall spec from the
// configuration (inbound ports), which every applied spec builds on.
func New(cfg *config.Config, base firewall.Spec, fw Firewall, tun Tunnel, p PIA, log *slog.Logger, onStatus func(Status)) *Supervisor {
	if onStatus == nil {
		onStatus = func(Status) {}
	}
	return &Supervisor{
		cfg: cfg, firewall: fw, tunnel: tun, pia: p, log: log, onStatus: onStatus,
		after: time.After, now: time.Now,
		cmds:   make(chan command, 1),
		spec:   base,
		status: Status{State: Init},
	}
}

// Reconnect asks for a reconnect to the next server; Stop takes the tunnel
// down until Start. They return at once; Run acts on them.
func (s *Supervisor) Reconnect() { s.send(cmdReconnect) }

// Stop takes the tunnel down (the network stays closed) until Start.
func (s *Supervisor) Stop() { s.send(cmdStop) }

// Start resumes after Stop.
func (s *Supervisor) Start() { s.send(cmdStart) }

func (s *Supervisor) send(c command) {
	select {
	case s.cmds <- c:
	default: // a command is already pending; the newest one wins next time
		select {
		case <-s.cmds:
		default:
		}
		s.cmds <- c
	}
}

// AllowBootstrap adds addresses to the firewall's bootstrap set, so
// piavpn's marked calls can reach them. pia.BootstrapHTTP calls it.
func (s *Supervisor) AllowBootstrap(ips []netip.Addr) error {
	s.specMu.Lock()
	defer s.specMu.Unlock()
	added := false
	for _, ip := range ips {
		if !slices.Contains(s.spec.BootstrapIPs, ip) {
			s.spec.BootstrapIPs = append(s.spec.BootstrapIPs, ip)
			added = true
		}
	}
	if !added {
		return nil
	}
	return s.firewall.Apply(context.Background(), s.spec)
}

// setSpec changes the tunnel-related parts of the firewall spec.
func (s *Supervisor) setSpec(ctx context.Context, endpoint netip.AddrPort, bootstrap []netip.Addr) error {
	s.specMu.Lock()
	defer s.specMu.Unlock()
	s.spec.WGEndpoint, s.spec.BootstrapIPs = endpoint, bootstrap
	return s.firewall.Apply(ctx, s.spec)
}

// Run drives the state machine until ctx ends. It never returns early on
// errors: they are logged, reported in the status, and retried.
func (s *Supervisor) Run(ctx context.Context) {
	for ctx.Err() == nil {
		switch s.status.State {
		case Init:
			s.init(ctx)
		case Connecting:
			s.connect(ctx)
		case Connected:
			s.monitor(ctx)
		case Reconnecting:
			s.reconnect()
		case AuthFailed:
			s.waitThen(ctx, randomBetween(authRetryMin, authRetryMax), Connecting)
		case Stopped:
			s.stopped(ctx)
		default:
			s.set(Init, nil)
		}
	}
}

// init creates wg0, retrying until it exists.
func (s *Supervisor) init(ctx context.Context) {
	if err := s.tunnel.EnsureInterface(s.cfg.Network.WGMTU); err != nil {
		s.set(Init, err)
		s.wait(ctx, backoffMin)
		return
	}
	s.set(Connecting, nil)
}

// connect makes one attempt with the next region.
func (s *Supervisor) connect(ctx context.Context) {
	if err := s.setSpec(ctx, netip.AddrPort{}, s.dohAddrs()); err != nil {
		s.set(Connecting, fmt.Errorf("updating the firewall: %w", err))
		s.wait(ctx, backoffMin)
		return
	}
	attempt, err := s.attempt(ctx)
	switch {
	case err == nil:
		s.failed, s.staleN = 0, 0
		s.status.Region, s.status.Server, s.status.Endpoint = attempt.region, attempt.server, attempt.peer.Endpoint
		s.status.PeerIP, s.status.ServerVIP, s.status.TLSMode = attempt.peer.PeerIP, attempt.peer.ServerVIP, attempt.peer.TLSMode
		s.set(Connected, nil)
		s.log.Info("connected", "region", attempt.region, "server", attempt.server, "endpoint", attempt.peer.Endpoint.String(), "tls", attempt.peer.TLSMode)
	case errors.Is(err, pia.ErrBadCredentials):
		s.log.Error("PIA refused the username or password; check the secret files. Retrying in 30-60 minutes")
		s.set(AuthFailed, err)
	case ctx.Err() != nil:
	default:
		s.log.Warn("connection attempt failed", "region", attempt.region, "err", err)
		s.set(Connecting, err)
		s.afterFailure(ctx, attempt.regions)
	}
}

// afterFailure moves to the next region, and backs off once every region
// has failed in this round.
func (s *Supervisor) afterFailure(ctx context.Context, regions int) {
	s.next++
	if regions > 0 && s.next < regions {
		return // try the next region straight away
	}
	s.next = 0
	d := backoff(s.failed)
	s.failed++
	s.log.Warn("every region failed; waiting before the next round", "wait", d.Round(time.Second).String())
	s.wait(ctx, d)
}

type attemptResult struct {
	region, server string
	regions        int // usable regions, for failover
	peer           *pia.Peer
}

// attempt connects to a server of the next usable region.
func (s *Supervisor) attempt(ctx context.Context) (attemptResult, error) {
	res, region, server, err := s.pickServer(ctx)
	if err != nil {
		return res, err
	}
	key, peer, err := s.register(ctx, region, server)
	if err != nil {
		return res, err
	}
	res.peer = peer
	return res, s.bringUp(ctx, key, peer)
}

// pickServer chooses a random WireGuard server of the next usable region.
func (s *Supervisor) pickServer(ctx context.Context) (attemptResult, pia.Region, pia.Server, error) {
	var res attemptResult
	list, fromCache, err := s.pia.ServerList(ctx)
	if errors.Is(err, pia.ErrCacheNotSaved) {
		s.log.Warn("could not save the server list to /state", "err", err)
	} else if err != nil {
		return res, pia.Region{}, pia.Server{}, fmt.Errorf("getting the server list: %w", err)
	}
	if fromCache {
		s.log.Warn("using the cached server list; PIA's list server is unreachable")
	}
	usable, unknown := list.Usable(s.cfg.PIA.Regions)
	if len(unknown) > 0 {
		s.log.Warn("PIA_REGIONS lists regions PIA does not have", "regions", unknown)
	}
	res.regions = len(usable)
	if len(usable) == 0 {
		return res, pia.Region{}, pia.Server{}, errors.New("none of PIA_REGIONS is online with port forwarding; check the region ids")
	}
	region := usable[s.next%len(usable)]
	server := region.Servers.WireGuard[randomIndex(len(region.Servers.WireGuard))]
	res.region, res.server = region.ID, server.CN
	return res, region, server, nil
}

// register creates a new key pair (in memory only, new for every
// connection) and registers its public half with the server.
func (s *Supervisor) register(ctx context.Context, region pia.Region, server pia.Server) (wgtypes.Key, *pia.Peer, error) {
	token, err := s.pia.Token(ctx)
	if err != nil {
		return wgtypes.Key{}, nil, err
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, nil, err
	}
	if err := s.AllowBootstrap([]netip.Addr{server.IP}); err != nil {
		return wgtypes.Key{}, nil, fmt.Errorf("allowing %s through the firewall: %w", server.IP, err)
	}
	peer, err := s.pia.AddKey(ctx, region, server, token, pia.Key(key.PublicKey()))
	var se *pia.StatusError
	if errors.As(err, &se) && (se.Status == 401 || se.Status == 403) {
		s.pia.InvalidateToken() // the next attempt gets a new one
	}
	return key, peer, err
}

// bringUp configures the tunnel and waits for the first handshake. The order
// matters: the peer first, then the firewall opens to its endpoint only, and
// the bootstrap exceptions close.
func (s *Supervisor) bringUp(ctx context.Context, key wgtypes.Key, peer *pia.Peer) error {
	// Again on every attempt: someone may have deleted wg0.
	if err := s.tunnel.EnsureInterface(s.cfg.Network.WGMTU); err != nil {
		return fmt.Errorf("creating %s: %w", netcfg.Interface, err)
	}
	err := s.tunnel.Configure(netcfg.Peer{PrivateKey: key, PublicKey: wgtypes.Key(peer.ServerKey), Endpoint: peer.Endpoint, Address: peer.PeerIP})
	if err != nil {
		return err
	}
	if err := s.setSpec(ctx, peer.Endpoint, nil); err != nil {
		return fmt.Errorf("opening the firewall to %s: %w", peer.Endpoint, err)
	}
	if err := s.awaitHandshake(ctx); err != nil {
		_ = s.tunnel.Deconfigure()
		return err
	}
	return nil
}

// awaitHandshake waits for WireGuard's first handshake with the new peer.
func (s *Supervisor) awaitHandshake(ctx context.Context) error {
	deadline := s.now().Add(handshakeTimeout)
	for {
		st, err := s.tunnel.Status()
		if err == nil && !st.LastHandshake.IsZero() {
			return nil
		}
		if !s.now().Before(deadline) {
			return fmt.Errorf("no WireGuard handshake within %s (is UDP to the server blocked?)", handshakeTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.after(500 * time.Millisecond):
		}
	}
}

// monitor checks a connected tunnel until it goes stale or a command comes.
func (s *Supervisor) monitor(ctx context.Context) {
	if !s.wait(ctx, checkInterval) {
		return // a command changed the state
	}
	st, err := s.tunnel.Status()
	switch {
	case err != nil:
		s.log.Error("reading the tunnel failed; reconnecting", "err", err)
		s.set(Reconnecting, fmt.Errorf("reading the tunnel: %w", err))
	case !st.HasPeer:
		s.log.Error("the tunnel lost its peer; reconnecting")
		s.set(Reconnecting, errors.New("the tunnel has no peer"))
	case s.now().Sub(st.LastHandshake) > staleHandshake:
		s.staleN++
		if s.staleN >= 2 {
			s.log.Error("no WireGuard handshake for too long; reconnecting", "last", st.LastHandshake)
			s.set(Reconnecting, fmt.Errorf("handshake older than %s", staleHandshake))
		}
	default:
		s.staleN = 0
	}
}

// reconnect drops the peer and connects again: to the same region first
// (another server is picked at random), and on failure to the next ones.
func (s *Supervisor) reconnect() {
	if err := s.tunnel.Deconfigure(); err != nil {
		s.log.Error("removing the old peer failed", "err", err)
	}
	s.set(Connecting, nil)
}

func (s *Supervisor) stopped(ctx context.Context) {
	if err := s.tunnel.Deconfigure(); err != nil {
		s.log.Error("removing the peer failed", "err", err)
	}
	_ = s.setSpec(ctx, netip.AddrPort{}, nil)
	for s.status.State == Stopped && ctx.Err() == nil {
		s.wait(ctx, time.Hour)
	}
}

// waitThen waits d and then moves to next, unless a command came first.
func (s *Supervisor) waitThen(ctx context.Context, d time.Duration, next State) {
	if s.wait(ctx, d) {
		s.set(next, nil)
	}
}

// wait sleeps for d. It returns false if ctx ended or a command arrived
// (the command has then been applied to the state).
func (s *Supervisor) wait(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-s.after(d):
		return true
	case c := <-s.cmds:
		s.apply(c)
		return false
	}
}

func (s *Supervisor) apply(c command) {
	switch {
	case c == cmdStop:
		s.log.Info("stopping the tunnel on request")
		s.set(Stopped, nil)
	case c == cmdStart && s.status.State == Stopped:
		s.log.Info("starting the tunnel on request")
		s.set(Connecting, nil)
	case c == cmdReconnect && s.status.State != Stopped:
		s.log.Info("reconnecting on request")
		s.set(Reconnecting, nil)
	}
}

// set changes the state and publishes the status.
func (s *Supervisor) set(st State, err error) {
	if st != s.status.State {
		s.status.Since = s.now()
		if st != Connected {
			s.status.Region, s.status.Server, s.status.Endpoint = "", "", netip.AddrPort{}
			s.status.PeerIP, s.status.ServerVIP, s.status.TLSMode = netip.Addr{}, netip.Addr{}, ""
		}
	}
	s.status.State = st
	s.status.LastError = ""
	if err != nil {
		s.status.LastError = err.Error()
	}
	s.onStatus(s.status)
}

func (s *Supervisor) dohAddrs() []netip.Addr {
	var out []netip.Addr
	for _, u := range s.cfg.DNS.BootstrapUpstreams() {
		out = append(out, u.Addr)
	}
	return out
}

// backoff is exponential from backoffMin to backoffMax, with ±20% jitter so
// many gateways do not retry in step.
func backoff(failures int) time.Duration {
	d := backoffMin
	for i := 0; i < failures && d < backoffMax; i++ {
		d *= 2
	}
	d = min(d, backoffMax)
	return d*8/10 + randomDuration(d*4/10)
}

func randomBetween(lo, hi time.Duration) time.Duration { return lo + randomDuration(hi-lo) }

func randomDuration(n time.Duration) time.Duration {
	if n <= 0 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return n / 2
	}
	return time.Duration(v.Int64())
}

func randomIndex(n int) int { return int(randomDuration(time.Duration(n))) }
