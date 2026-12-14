// Package portforward keeps a forwarded port on the PIA server the tunnel
// is connected to.
//
// On a new connection it reuses the saved lease when that lease belongs to
// the same server, so a restart keeps the port. Otherwise, or when the
// lease nears its expiry (renewAt), or its port is one piavpn needs for
// itself, it asks for a new one. It then binds the port every 15 minutes, as PIA
// requires. Failures are retried with a backoff and never touch the tunnel.
//
// The Manager is driven by the supervisor's state machine (Connected, Tick,
// Disconnected) from one goroutine; Status may be read from any.
package portforward

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/state"
)

// Timing. Variables so tests can shorten them.
var (
	// BindInterval is how often the port is bound again; PIA drops a port
	// that is not.
	BindInterval = 15 * time.Minute
	// RenewBefore: a lease is replaced (a new port) this long before it
	// expires; see renewAt.
	RenewBefore = 7 * 24 * time.Hour
	// Failed calls are retried after RetryMin, doubling up to RetryMax: well
	// inside BindInterval, so a lost bind is soon retried.
	RetryMin = 30 * time.Second
	RetryMax = 5 * time.Minute
)

// API is PIA's port-forwarding calls (pia.PortForwardClient).
type API interface {
	GetSignature(ctx context.Context, s pia.Server, token config.Secret) (*pia.Grant, error)
	BindPort(ctx context.Context, s pia.Server, g *pia.Grant) error
}

// Tokens hands out PIA's token (pia.Service).
type Tokens interface {
	Token(ctx context.Context) (config.Secret, error)
	InvalidateToken()
}

// Status is the forwarded port, for the status file and the health check.
type Status struct {
	Port      uint16    `json:"port,omitempty"` // 0 until the first bind on this connection
	Expires   time.Time `json:"expires,omitzero"`
	BoundAt   time.Time `json:"bound_at,omitzero"`
	LastError string    `json:"last_error,omitempty"`
}

// Manager keeps the port. Set the exported fields, then let the
// supervisor drive it.
type Manager struct {
	API      API
	Tokens   Tokens
	State    *state.Store
	Reserved []uint16 // ports in use inside the namespace, never forwarded
	Log      *slog.Logger
	Now      func() time.Time // for tests; nil means time.Now

	region   pia.Region
	server   pia.Server
	grant    *pia.Grant // the lease in use; nil: ask for one
	obtained time.Time  // when PIA issued grant
	nextAt   time.Time  // when Tick next acts
	failures int        // consecutive failures, for the backoff

	mu     sync.Mutex
	status Status
}

// Connected starts on a new connection to server s of region r.
func (m *Manager) Connected(r pia.Region, s pia.Server) {
	m.region, m.server = r, s
	m.grant, m.obtained, m.nextAt, m.failures = nil, time.Time{}, time.Time{}, 0
	m.setStatus(Status{})
	st, err := m.State.Load()
	if err != nil {
		return
	}
	if l := st.Lease; l.IsSet() && l.Region == r.ID && l.Server == s.CN && l.ServerIP == s.IP {
		m.grant = &pia.Grant{Port: l.Port, Expires: l.Expires, Payload: l.Payload, Signature: l.Signature}
		m.obtained = l.Obtained
		m.Log.Info("reusing the saved forwarded port", "port", l.Port, "server", s.CN)
	}
}

// Disconnected forgets the connection. The saved lease stays, for the
// next connection to the same server.
func (m *Manager) Disconnected() {
	m.region, m.server, m.grant = pia.Region{}, pia.Server{}, nil
	m.setStatus(Status{})
}

// LastServer is the server of the saved lease (its name and address), which
// the supervisor prefers so a restart keeps the port.
func (m *Manager) LastServer() (region string, server pia.Server) {
	st, err := m.State.Load()
	if err != nil || !st.Lease.IsSet() {
		return "", pia.Server{}
	}
	s := pia.Server{CN: st.Lease.Server, IP: st.Lease.ServerIP}
	if pia.CheckServer(s) != nil {
		return "", pia.Server{} // the state file is not trusted more than the server list
	}
	return st.Lease.Region, s
}

// Status returns the current port.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// Tick does whatever is due: get a lease, bind it, or nothing.
func (m *Manager) Tick(ctx context.Context) {
	if m.server.CN == "" || m.now().Before(m.nextAt) {
		return
	}
	err := m.step(ctx)
	if err == nil {
		m.failures, m.nextAt = 0, m.now().Add(BindInterval)
		return
	}
	if ctx.Err() != nil {
		return
	}
	d := backoff(m.failures)
	m.failures++
	m.nextAt = m.now().Add(d)
	m.Log.Warn("port forwarding failed; the tunnel is unaffected", "err", err, "retry_in", d.String())
	st := m.Status()
	st.LastError = err.Error()
	m.setStatus(st)
}

// step makes sure there is a usable lease, then binds it.
func (m *Manager) step(ctx context.Context) error {
	if m.grant != nil {
		if reason := m.unusable(m.grant); reason != "" {
			m.Log.Info("asking PIA for a new forwarded port", "reason", reason)
			m.drop()
		}
	}
	if m.grant == nil {
		if err := m.newGrant(ctx); err != nil {
			return err
		}
	}
	err := m.API.BindPort(ctx, m.server, m.grant)
	if refused(err) {
		m.drop() // the next try asks for a new port
		return err
	}
	if err != nil {
		return err
	}
	if m.Status().Port != m.grant.Port {
		m.Log.Info("port forwarded", "port", m.grant.Port, "server", m.server.CN, "expires", m.grant.Expires.Format(time.DateOnly))
	}
	m.setStatus(Status{Port: m.grant.Port, Expires: m.grant.Expires, BoundAt: m.now()})
	return nil
}

// unusable says why the lease in use must be replaced, or "".
func (m *Manager) unusable(g *pia.Grant) string {
	switch {
	case slices.Contains(m.Reserved, g.Port):
		return reservedReason(g.Port)
	case !m.now().Before(renewAt(m.obtained, g.Expires)):
		return fmt.Sprintf("port %d expires at %s", g.Port, g.Expires.Format(time.RFC3339))
	}
	return ""
}

func reservedReason(port uint16) string {
	return fmt.Sprintf("port %d is used inside the gateway (WEBUI_PORT, INBOUND_PORTS or the control API)", port)
}

// renewAt is when a lease is replaced: RenewBefore ahead of its expiry, or
// a quarter of its lifetime ahead for a short one, so that a new lease is
// never replaced at once. PIA's leases last about two months.
func renewAt(obtained, expires time.Time) time.Time {
	ahead := RenewBefore
	if life := expires.Sub(obtained); !obtained.IsZero() && life/4 < ahead {
		ahead = life / 4
	}
	return expires.Add(-ahead)
}

// newGrant asks the server for a port and saves the lease.
func (m *Manager) newGrant(ctx context.Context) error {
	token, err := m.Tokens.Token(ctx)
	if err != nil {
		return fmt.Errorf("getting a PIA token: %w", err)
	}
	g, err := m.API.GetSignature(ctx, m.server, token)
	var se *pia.StatusError
	if errors.As(err, &se) && (se.Status == 401 || se.Status == 403) {
		m.Tokens.InvalidateToken() // the next try gets a new one
	}
	if err != nil {
		return err
	}
	if slices.Contains(m.Reserved, g.Port) {
		return fmt.Errorf("PIA gave an unusable port: %s", reservedReason(g.Port))
	}
	m.grant, m.obtained = g, m.now()
	lease := state.Lease{
		Region: m.region.ID, Server: m.server.CN, ServerIP: m.server.IP,
		Port: g.Port, Obtained: m.obtained, Expires: g.Expires, Payload: g.Payload, Signature: g.Signature,
	}
	if err := m.State.Update(func(st *state.State) { st.Lease = lease }); err != nil {
		m.Log.Warn("could not save the forwarded port; a restart will get a new one", "err", err)
	}
	return nil
}

// drop forgets the lease in use, here and in the state file.
func (m *Manager) drop() {
	if m.grant == nil {
		return
	}
	port := m.grant.Port
	m.grant = nil
	err := m.State.Update(func(st *state.State) {
		if st.Lease.Port == port && st.Lease.Server == m.server.CN {
			st.Lease = state.Lease{}
		}
	})
	if err != nil {
		m.Log.Warn("could not update the state file", "err", err)
	}
}

// refused reports whether PIA rejected the lease itself (expired, unknown,
// or the port is taken), so only a new one can help. Network errors and
// server faults are not: the same lease is tried again.
func refused(err error) bool {
	var be *pia.BindError
	var se *pia.StatusError
	return errors.As(err, &be) || errors.As(err, &se) && (se.Status == 401 || se.Status == 403 || se.Status == 409)
}

func (m *Manager) setStatus(st Status) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status = st
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func backoff(failures int) time.Duration {
	d := RetryMin << min(failures, 10)
	return min(d, RetryMax)
}
