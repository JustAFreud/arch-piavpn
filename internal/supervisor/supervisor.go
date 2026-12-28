// Package supervisor keeps the tunnel up: it connects to the first working
// region, watches the handshake, reconnects and fails over, and backs off
// when PIA is unreachable. While connected it also keeps the forwarded
// port. All of it is one state machine (Run).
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
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/portforward"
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

// StaleHandshake is the oldest handshake a working tunnel has: WireGuard
// rekeys after 120 s while packets flow, and the keepalive keeps them
// flowing. The health check uses the same age.
const StaleHandshake = 180 * time.Second

// Timing. Variables so tests can shorten them.
var (
	handshakeTimeout = 20 * time.Second // after configuring, a handshake must follow
	checkInterval    = 15 * time.Second // how often a connected tunnel is checked
	backoffMin       = 30 * time.Second
	backoffMax       = 15 * time.Minute
	authRetryMin     = 30 * time.Minute // slow, so a wrong password cannot lock the account
	authRetryMax     = 60 * time.Minute
	// portTimeout bounds one round of port forwarding, during which the
	// state machine does nothing else.
	portTimeout = time.Minute
	// requestGap spaces the connections that Start and Reconnect ask for: a
	// client looping stop/start must not churn through PIA's servers.
	requestGap = time.Minute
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
	AddKey(ctx context.Context, s pia.Server, token config.Secret, pub wgtypes.Key) (*pia.Peer, error)
}

// PortForwarder keeps a forwarded port on the connected server
// (portforward.Manager).
type PortForwarder interface {
	Connected(r pia.Region, s pia.Server)
	Disconnected()
	Tick(ctx context.Context)
	Status() portforward.Status
	LastServer() (region string, server pia.Server)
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
	DNS       []netip.Addr   `json:"dns,omitempty"` // PIA's resolvers, reachable only through the tunnel
	LastError string         `json:"last_error,omitempty"`
	// PortForwarding is on; Port is the forwarded port while connected,
	// set once it is bound and open in the firewall.
	PortForwarding bool                `json:"port_forwarding,omitempty"`
	Port           *portforward.Status `json:"forwarded_port,omitempty"`
}

// requests holds what Stop, Start and Reconnect asked for until Run acts
// on it. Only the latest wanted state counts, but a reconnect is kept until
// done: a stop quickly followed by a start (how qBittorrent's image restarts
// the VPN) still reconnects, even if Run was busy in between.
type requests struct {
	mu        sync.Mutex
	stopped   bool               // the tunnel should be down
	reconnect bool               // connect once more, to another server
	wake      chan struct{}      // capacity 1: wakes Run when it waits
	cancel    context.CancelFunc // ends the step in progress on Stop (nil: none)
}

// cancellable returns a context for one step (a connection attempt, a
// port-forwarding round) that Stop cancels, so a stop takes effect at once
// rather than after the step's own timeouts. done must be called when the
// step ends. A stop already requested cancels it at once.
func (r *requests) cancellable(ctx context.Context) (stepCtx context.Context, done func()) {
	c, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	if r.stopped {
		cancel()
	} else {
		r.cancel = cancel
	}
	r.mu.Unlock()
	return c, func() {
		r.mu.Lock()
		r.cancel = nil
		r.mu.Unlock()
		cancel()
	}
}

// update changes the requests under the lock, then wakes Run.
func (r *requests) update(change func()) {
	r.mu.Lock()
	change()
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default: // a wake-up is already pending; Run reads the latest requests
	}
}

// take returns the wanted state and whether a reconnect is pending, and
// clears the latter.
func (r *requests) take() (stopped, reconnect bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	reconnect, r.reconnect = r.reconnect, false
	return r.stopped, reconnect
}

// Supervisor runs the state machine. Create it with New.
type Supervisor struct {
	cfg      *config.Config
	firewall Firewall
	tunnel   Tunnel
	pia      PIA
	pf       PortForwarder // nil: port forwarding is off
	log      *slog.Logger
	// dnsFailing reports how long DNS through the tunnel has failed (nil:
	// not watched); see WatchDNS.
	dnsFailing func() time.Duration
	onStatus   func(Status)
	after      func(time.Duration) <-chan time.Time
	now        func() time.Time

	req    requests
	failed int // consecutive rounds in which every region failed
	next   int // index into the usable regions for the next attempt (it wraps)
	tried  int // regions that failed in this round
	staleN int // consecutive stale handshake checks
	// Servers not to pick, until a connection is up: avoid, by region, is the
	// one its last attempt failed on; left is the one a request or recover
	// left.
	avoid       map[string]string
	left        string
	requestedAt time.Time              // when the last requested connection may start
	recoveredAt time.Time              // the last move away from a failing server (see recover)
	authRetryAt time.Time              // after refused credentials, no attempt before this
	authErr     error                  // the refusal, shown again while waiting
	status      Status                 // owned by Run
	published   atomic.Pointer[Status] // the last status published, for Status()
	specMu      sync.Mutex
	spec        firewall.Spec
}

// WatchDNS makes DNS failures count among the reasons to move to another
// server (see recover). failing reports how long DNS through the tunnel has
// failed (dns.Forwarder.FailingFor). Call it before Run.
func (s *Supervisor) WatchDNS(failing func() time.Duration) { s.dnsFailing = failing }

// New returns a supervisor; base is the firewall spec from the
// configuration (inbound ports), which every applied spec builds on. pf is
// nil when port forwarding is off.
func New(cfg *config.Config, base firewall.Spec, fw Firewall, tun Tunnel, p PIA, pf PortForwarder, log *slog.Logger, onStatus func(Status)) *Supervisor {
	return &Supervisor{
		cfg: cfg, firewall: fw, tunnel: tun, pia: p, pf: pf, log: log, onStatus: onStatus,
		after: time.After, now: time.Now,
		req:    requests{wake: make(chan struct{}, 1)},
		spec:   base,
		status: Status{State: Init, PortForwarding: pf != nil},
		avoid:  map[string]string{},
	}
}

// Stop takes the tunnel down until Start; the network stays closed. Start
// connects again, to another server of the region; Reconnect moves to
// another server now. They return at once, and Run acts on them. Requested
// connections are at least a minute apart.
func (s *Supervisor) Stop() {
	s.req.update(func() {
		s.req.stopped, s.req.reconnect = true, false
		if s.req.cancel != nil {
			s.req.cancel() // the attempt or port round in progress ends now
		}
	})
}

// Start undoes Stop (see Stop).
func (s *Supervisor) Start() {
	s.req.update(func() {
		if s.req.stopped {
			s.req.stopped, s.req.reconnect = false, true
		}
	})
}

// Reconnect moves to another server (see Stop). It is ignored while
// stopped.
func (s *Supervisor) Reconnect() {
	s.req.update(func() {
		if !s.req.stopped {
			s.req.reconnect = true
		}
	})
}

// Status returns the last status Run published; safe from any goroutine.
func (s *Supervisor) Status() Status {
	if st := s.published.Load(); st != nil {
		return *st
	}
	return Status{State: Init, PortForwarding: s.pf != nil}
}

// publish makes the status visible: to Status() and to onStatus.
func (s *Supervisor) publish() {
	st := s.status
	s.published.Store(&st)
	s.onStatus(st)
}

// Running reports the wanted state: false from Stop until Start.
func (s *Supervisor) Running() bool {
	s.req.mu.Lock()
	defer s.req.mu.Unlock()
	return !s.req.stopped
}

// ErrTunnelSet is AllowBootstrap's answer while a tunnel is set up: piavpn's
// own calls then go through it, never outside it.
var ErrTunnelSet = errors.New("a tunnel is set up; piavpn's calls go through it")

// AllowBootstrap adds ip to the firewall's bootstrap set, so piavpn's
// marked calls can reach it outside the tunnel. Only piavpn's dialler calls
// it, just before it dials ip (cmd/piavpn); the set empties whenever the
// tunnel's endpoint changes (setEndpoint).
//
// While an endpoint is set (from just before a peer is configured until the
// next attempt or a stop) it refuses with ErrTunnelSet, and the dialler
// sends the call through the tunnel instead. The choice is made here, under
// the lock setEndpoint takes, so no call opens the exception while a tunnel
// is up.
func (s *Supervisor) AllowBootstrap(ip netip.Addr) error {
	s.specMu.Lock()
	defer s.specMu.Unlock()
	if s.spec.WGEndpoint.IsValid() {
		return ErrTunnelSet
	}
	if slices.Contains(s.spec.BootstrapIPs, ip) {
		return nil
	}
	s.spec.BootstrapIPs = append(s.spec.BootstrapIPs, ip)
	return s.firewall.Apply(context.Background(), s.spec)
}

// setEndpoint opens the firewall to the tunnel's endpoint (none: closed)
// and empties the bootstrap set. The forwarded port closes too: it belongs
// to a connection, and the next one opens its own (setForwardedPort).
func (s *Supervisor) setEndpoint(ctx context.Context, endpoint netip.AddrPort) error {
	s.specMu.Lock()
	defer s.specMu.Unlock()
	s.spec.WGEndpoint, s.spec.BootstrapIPs, s.spec.ForwardedPort = endpoint, nil, 0
	return s.firewall.Apply(ctx, s.spec)
}

// setForwardedPort opens port on wg0 (0 closes it).
func (s *Supervisor) setForwardedPort(ctx context.Context, port uint16) error {
	s.specMu.Lock()
	defer s.specMu.Unlock()
	if s.spec.ForwardedPort == port {
		return nil
	}
	s.spec.ForwardedPort = port
	// Even on error the firewall keeps this spec as the one its watchdog
	// restores, so s.spec stays in step with it: a later close is never
	// skipped because the record said the port was already closed.
	return s.firewall.Apply(ctx, s.spec)
}

// Run drives the state machine until ctx ends. It never returns early on
// errors: they are logged, reported in the status, and retried.
func (s *Supervisor) Run(ctx context.Context) {
	for ctx.Err() == nil {
		select { // requests made while busy
		case <-s.req.wake:
			s.applyRequests()
		default:
		}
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
			s.waitThen(ctx, s.authRetryAt.Sub(s.now()), Connecting)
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
	if d := s.requestedAt.Sub(s.now()); d > 0 {
		s.log.Info("waiting before the requested connection; they are at least a minute apart", "wait", d.Round(time.Second).String())
		if !s.wait(ctx, d) {
			return
		}
	}
	// Each attempt starts with an empty bootstrap set: the bootstrap dialler
	// adds each address as it is dialled.
	if err := s.setEndpoint(ctx, netip.AddrPort{}); err != nil {
		s.set(Connecting, fmt.Errorf("updating the firewall: %w", err))
		s.wait(ctx, backoffMin)
		return
	}
	actx, done := s.req.cancellable(ctx)
	attempt, err := s.attempt(actx, ctx)
	cancelled := actx.Err() != nil
	done()
	if errors.Is(err, pia.ErrBadCredentials) {
		// Even when a request came during the attempt: the login is never
		// cut short (see register), and no request shortens the wait
		// before the credentials are tried again. A stop still stops; a
		// restart stays in AUTH_FAILED.
		s.log.Error("PIA refused the username or password; check the secret files. Retrying in 30-60 minutes")
		s.authRetryAt, s.authErr = s.now().Add(randomBetween(authRetryMin, authRetryMax)), err
		s.set(AuthFailed, err)
		s.applyRequests()
		return
	}
	if ctx.Err() == nil && (cancelled || !s.Running()) {
		// A stop came during the attempt: none of the rest happens (no
		// CONNECTED, no port), and Stopped takes the peer down. After a
		// stop and a start, the next attempt avoids this server.
		s.applyRequests()
		if attempt.server.CN != "" {
			s.avoid[attempt.region.ID] = attempt.server.CN
		}
		return
	}
	switch {
	case err == nil:
		s.failed, s.tried, s.staleN, s.left = 0, 0, 0, ""
		clear(s.avoid)
		s.status.Region, s.status.Server, s.status.Endpoint = attempt.region.ID, attempt.server.CN, attempt.peer.Endpoint
		s.status.PeerIP, s.status.ServerVIP = attempt.peer.PeerIP, attempt.peer.ServerVIP
		s.status.DNS = attempt.peer.DNS
		s.set(Connected, nil)
		s.log.Info("connected", "region", attempt.region.ID, "server", attempt.server.CN, "endpoint", attempt.peer.Endpoint.String())
		if s.pf != nil {
			s.pf.Connected(attempt.region, attempt.server)
			s.forwardPort(ctx)
		}
	case ctx.Err() != nil:
	default:
		s.log.Warn("connection attempt failed", "region", attempt.region.ID, "err", err)
		s.avoid[attempt.region.ID] = attempt.server.CN
		s.set(Connecting, err)
		s.afterFailure(ctx, attempt.regions)
	}
}

// afterFailure moves to the next region, and backs off once every region
// has failed in this round. A round starts with the region of the lost
// connection, which need not be the first, so the regions are counted.
func (s *Supervisor) afterFailure(ctx context.Context, regions int) {
	s.next++
	s.tried++
	if s.tried < regions {
		return // try the next region straight away
	}
	s.next, s.tried = 0, 0
	d := backoff(s.failed)
	s.failed++
	s.log.Warn("every region failed; waiting before the next round", "wait", d.Round(time.Second).String())
	s.wait(ctx, d)
}

type attemptResult struct {
	region  pia.Region
	server  pia.Server
	regions int // usable regions, for failover
	peer    *pia.Peer
}

// attempt connects to a server of the next usable region. A request (Stop)
// ends ctx; only shutdown ends loginCtx, which the login uses (see
// register).
func (s *Supervisor) attempt(ctx, loginCtx context.Context) (attemptResult, error) {
	res, err := s.pickServer(ctx)
	if err != nil {
		return res, err
	}
	key, peer, err := s.register(ctx, loginCtx, res.server)
	if err != nil {
		return res, err
	}
	res.peer = peer
	return res, s.bringUp(ctx, key, peer)
}

// pickServer chooses a WireGuard server of the next usable region: the
// one holding the saved forwarded port (so the port stays the same), or one
// of the list at random.
func (s *Supervisor) pickServer(ctx context.Context) (attemptResult, error) {
	var res attemptResult
	list, fromCache, err := s.pia.ServerList(ctx)
	if errors.Is(err, pia.ErrCacheNotSaved) {
		s.log.Warn("could not save the server list to /state", "err", err)
	} else if err != nil {
		return res, fmt.Errorf("getting the server list: %w", err)
	}
	if fromCache {
		s.log.Warn("using the cached server list; PIA's list server is unreachable")
	}
	usable, unknown := list.Usable(s.cfg.PIA.Regions, s.pf != nil)
	if len(unknown) > 0 {
		s.log.Warn("PIA_REGIONS lists regions PIA does not have; 'piavpn regions' lists them", "regions", unknown)
	}
	res.regions = len(usable)
	if len(usable) == 0 {
		what := "online"
		if s.pf != nil {
			what = "online with port forwarding"
		}
		return res, fmt.Errorf("none of PIA_REGIONS is %s; 'piavpn regions' lists the ids", what)
	}
	res.region = usable[s.next%len(usable)]
	if server, ok := s.lastServer(res.region); ok {
		res.server = server
	} else {
		res.server = pickServer(res.region.Servers.WireGuard, s.avoid[res.region.ID], s.left)
	}
	return res, nil
}

// pickServer picks one of servers at random, but none of avoid. If that
// leaves none (PIA's list names two servers for many regions), it gives up
// avoiding them one at a time, the first of avoid first.
func pickServer(servers []pia.Server, avoid ...string) pia.Server {
	for {
		others := slices.DeleteFunc(slices.Clone(servers), func(sv pia.Server) bool { return slices.Contains(avoid, sv.CN) })
		if len(others) > 0 || len(avoid) == 0 {
			return others[randomIndex(len(others))]
		}
		avoid = avoid[1:]
	}
}

// lastServer is the server of the saved forwarded port, if it belongs to
// region r and is not to be avoided (see Supervisor.avoid and left).
//
// It need not be in the current list: PIA's list names a rotating subset of
// each region's servers, so it usually is not. It came from a verified list,
// and addKey checks its name against PIA's pinned CA; if it is gone, that
// attempt fails and the next one picks from the list.
func (s *Supervisor) lastServer(r pia.Region) (pia.Server, bool) {
	if s.pf == nil {
		return pia.Server{}, false
	}
	region, server := s.pf.LastServer()
	if region != r.ID || server.CN == "" || !server.IP.IsValid() || server.CN == s.avoid[r.ID] || server.CN == s.left {
		return pia.Server{}, false
	}
	return server, true
}

// register creates a new key pair (in memory only, new for every
// connection) and registers its public half with the server.
//
// The login runs to its end even if a stop comes meanwhile: PIA counts a
// refused login whether or not piavpn waits for the answer, and only the
// answer tells piavpn to wait 30-60 minutes before the next one. Cut short,
// a client restarting the tunnel during each retry would make piavpn log in
// about once a minute. The login is a single HTTPS request with a timeout.
func (s *Supervisor) register(ctx, loginCtx context.Context, server pia.Server) (wgtypes.Key, *pia.Peer, error) {
	token, err := s.pia.Token(loginCtx)
	if err != nil {
		return wgtypes.Key{}, nil, err
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, nil, err
	}
	peer, err := s.pia.AddKey(ctx, server, token, key.PublicKey())
	if pia.TokenRejected(err) {
		s.pia.InvalidateToken() // the next attempt gets a new one
	}
	return key, peer, err
}

// bringUp configures the tunnel and waits for the first handshake. The order
// matters: the firewall opens to the peer's endpoint only (the bootstrap
// exceptions close), then the peer is configured. WireGuard sends a handshake
// at once, and if the firewall drops it, the next one only 5 s later.
func (s *Supervisor) bringUp(ctx context.Context, key wgtypes.Key, peer *pia.Peer) error {
	// Again on every attempt: someone may have deleted wg0.
	if err := s.tunnel.EnsureInterface(s.cfg.Network.WGMTU); err != nil {
		return fmt.Errorf("creating %s: %w", netcfg.Interface, err)
	}
	if err := s.setEndpoint(ctx, peer.Endpoint); err != nil {
		return fmt.Errorf("opening the firewall to %s: %w", peer.Endpoint, err)
	}
	err := s.tunnel.Configure(netcfg.Peer{PrivateKey: key, PublicKey: peer.ServerKey, Endpoint: peer.Endpoint, Address: peer.PeerIP})
	if err != nil {
		return err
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
	case s.now().Sub(st.LastHandshake) > StaleHandshake:
		s.staleN++
		if s.staleN >= 2 {
			s.log.Error("no WireGuard handshake for too long; reconnecting", "last", st.LastHandshake)
			s.set(Reconnecting, fmt.Errorf("handshake older than %s", StaleHandshake))
		}
	default:
		s.staleN = 0
	}
	if s.status.State == Connected {
		s.forwardPort(ctx)
		s.recover()
	}
}

// Recovery: Docker only reports an unhealthy container, it does not fix it,
// so piavpn itself moves to another server when the forwarded port or DNS
// keeps failing on this one.
const (
	portGrace  = 10 * time.Minute // a new connection's time to get a port
	StaleBind  = 20 * time.Minute // a bound port not renewed for longer is failing (binds are every 15 min)
	dnsGrace   = 5 * time.Minute  // DNS failing this long
	recoverGap = 30 * time.Minute // between such moves, in case the fault is not the server's
)

// recover reconnects to another server if the connection is failing (see
// failing), at most once per recoverGap.
func (s *Supervisor) recover() {
	reason := s.failing()
	if reason == "" || (!s.recoveredAt.IsZero() && s.now().Sub(s.recoveredAt) < recoverGap) {
		return
	}
	s.log.Warn(reason+"; reconnecting to another server", "region", s.status.Region, "server", s.status.Server)
	s.recoveredAt = s.now()
	s.leave()
	s.set(Reconnecting, errors.New(reason))
}

// failing says what is wrong with a connected tunnel that another server
// may fix, or "".
func (s *Supervisor) failing() string {
	now := s.now()
	if s.pf != nil {
		p := s.status.Port
		switch {
		case (p == nil || p.Port == 0) && now.Sub(s.status.Since) > portGrace:
			return fmt.Sprintf("no forwarded port after %s", portGrace)
		case p != nil && p.Port != 0 && now.Sub(p.BoundAt) > StaleBind:
			return fmt.Sprintf("forwarded port %d not renewed for %s", p.Port, StaleBind)
		}
	}
	if s.dnsFailing != nil {
		if d := s.dnsFailing(); d >= dnsGrace {
			return fmt.Sprintf("DNS through this server has failed for %s", d.Round(time.Second))
		}
	}
	return ""
}

// forwardPort lets the port forwarder do what is due, then opens its port
// in the firewall (on wg0 only) and publishes it. A failure here never
// affects the tunnel.
func (s *Supervisor) forwardPort(ctx context.Context) {
	if s.pf == nil {
		return
	}
	tctx, cancel := context.WithTimeout(ctx, portTimeout)
	sctx, done := s.req.cancellable(tctx)
	s.pf.Tick(sctx)
	done()
	cancel()
	if !s.Running() {
		return // stopping: Stopped closes the port with the endpoint
	}
	st := s.pf.Status()
	if err := s.setForwardedPort(ctx, st.Port); err != nil {
		s.log.Error("opening the forwarded port in the firewall failed", "port", st.Port, "err", err)
		st.Port, st.LastError = 0, "opening the port in the firewall: "+err.Error()
	}
	if s.status.Port == nil || *s.status.Port != st {
		s.status.Port = &st
		s.publish()
	}
}

// reconnect drops the peer and connects again: to the same region first
// (another server is picked at random), and on failure to the next ones.
func (s *Supervisor) reconnect() {
	s.disconnected()
	if err := s.tunnel.Deconfigure(); err != nil {
		s.log.Error("removing the old peer failed", "err", err)
	}
	s.set(Connecting, nil)
}

func (s *Supervisor) stopped(ctx context.Context) {
	s.disconnected()
	if err := s.tunnel.Deconfigure(); err != nil {
		s.log.Error("removing the peer failed", "err", err)
	}
	_ = s.setEndpoint(ctx, netip.AddrPort{})
	for s.status.State == Stopped && ctx.Err() == nil {
		s.wait(ctx, time.Hour)
	}
}

// disconnected tells the port forwarder the connection is gone; the
// firewall closes the port with the next setEndpoint.
func (s *Supervisor) disconnected() {
	if s.pf != nil {
		s.pf.Disconnected()
	}
}

// waitThen waits d and then moves to next, unless a command came first.
func (s *Supervisor) waitThen(ctx context.Context, d time.Duration, next State) {
	if s.wait(ctx, d) {
		s.set(next, nil)
	}
}

// wait sleeps for d. It returns false if ctx ended, or if a request
// changed the state (see applyRequests).
func (s *Supervisor) wait(ctx context.Context, d time.Duration) bool {
	timer := s.after(d)
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer:
			return true
		case <-s.req.wake:
			if s.applyRequests() {
				return false
			}
		}
	}
}

// applyRequests acts on Stop, Start and Reconnect, and reports whether the
// state changed.
func (s *Supervisor) applyRequests() bool {
	stopped, reconnect := s.req.take()
	switch st := s.status.State; {
	case stopped && st != Stopped:
		s.log.Info("stopping the tunnel on request; the network stays closed")
		s.leave()
		s.set(Stopped, nil)
	case !stopped && st == Stopped && s.now().Before(s.authRetryAt):
		s.log.Warn("starting on request, but PIA refused the credentials; waiting before the next try", "until", s.authRetryAt.Format(time.TimeOnly))
		s.set(AuthFailed, s.authErr)
	case !stopped && st == Stopped:
		s.log.Info("starting the tunnel on request, on another server")
		s.spaceRequests()
		s.set(Connecting, nil)
	case reconnect && st == AuthFailed:
		s.log.Warn("not reconnecting: PIA refused the credentials; fix the secret files and restart the container")
		return false
	case reconnect && (st == Connected || st == Connecting):
		s.log.Info("reconnecting on request, to another server")
		s.leave()
		s.spaceRequests()
		s.set(Reconnecting, nil)
	default:
		return false
	}
	return true
}

// leave marks the current server as one not to go back to (see left).
func (s *Supervisor) leave() {
	if s.status.Server != "" {
		s.left = s.status.Server
	}
}

// spaceRequests sets when a requested connection may start: at least
// requestGap after the previous one (connect waits until then). A request
// during that wait is served by the connection it waits for.
func (s *Supervisor) spaceRequests() {
	if s.requestedAt.After(s.now()) {
		return
	}
	next := s.requestedAt.Add(requestGap)
	if now := s.now(); next.Before(now) {
		next = now
	}
	s.requestedAt = next
}

// set changes the state and publishes the status.
func (s *Supervisor) set(st State, err error) {
	if st != s.status.State {
		s.status.Since = s.now()
		if st != Connected {
			s.status.Region, s.status.Server, s.status.Endpoint = "", "", netip.AddrPort{}
			s.status.PeerIP, s.status.ServerVIP = netip.Addr{}, netip.Addr{}
			s.status.DNS, s.status.Port = nil, nil
		}
	}
	s.status.State = st
	s.status.LastError = ""
	if err != nil {
		s.status.LastError = err.Error()
	}
	s.publish()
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
