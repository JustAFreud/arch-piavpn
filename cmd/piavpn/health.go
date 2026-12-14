package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/dns"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

// runHealth is the container health check ("piavpn health"): exit 0 when
// healthy. It re-runs the setup checks and verifies the live firewall and
// routing, the tunnel, the forwarded port and DNS. Docker reads only the
// exit code; the message is for "docker inspect".
func runHealth(ctx context.Context, stderr io.Writer) int {
	if problem := healthProblem(ctx); problem != "" {
		_, _ = io.WriteString(stderr, "unhealthy: "+problem+"\n")
		return 1
	}
	return 0
}

// healthyHandshake is the oldest handshake a working tunnel has. The
// supervisor reconnects at the same age.
const healthyHandshake = supervisor.StaleHandshake

// healthyBind: a forwarded port not bound for longer is failing (binds are
// every 15 minutes, retried within 5 when they fail). The supervisor moves
// to another server at the same age.
const healthyBind = supervisor.StaleBind

// healthProblem returns what is wrong, or "" when the gateway is healthy:
// the setup is right, the kill switch is intact, the supervisor reports a
// connection, wg0 itself has a peer with a recent handshake (the status
// file alone could be left over from a core that died), the port is bound,
// and DNS answers through the tunnel.
func healthProblem(ctx context.Context) string {
	if r := checkSetup(); !r.ok() {
		return "setup checks fail (" + r.failing() + "); run 'piavpn check'"
	}
	if p := newKillSwitch().Problems(ctx); len(p) > 0 {
		return strings.Join(p, "; ")
	}
	st, err := readStatus(statusFile)
	switch {
	case err != nil:
		return "no status yet (starting)"
	case st.State != supervisor.Connected:
		msg := "the tunnel is " + string(st.State)
		if st.LastError != "" {
			msg += ": " + st.LastError
		}
		return msg
	}
	wg, err := tunnelStatus()
	switch {
	case err != nil:
		return err.Error()
	case !wg.HasPeer:
		return netcfg.Interface + " has no peer"
	case time.Since(wg.LastHandshake) > healthyHandshake:
		return "no WireGuard handshake since " + wg.LastHandshake.Format(time.RFC3339)
	}
	if p := portProblem(&st); p != "" {
		return p
	}
	return dnsProblem(ctx)
}

// dnsProblem: the namespace's resolver answers through the tunnel (a name
// no cache has, see dns.Canary). Tests replace it.
var dnsProblem = func(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := dns.Canary(ctx, dnsAddr); err != nil {
		return "DNS: " + err.Error()
	}
	return ""
}

// portProblem: with port forwarding on, a port must be open and bound
// recently (it is bound every 15 minutes).
func portProblem(st *supervisor.Status) string {
	switch {
	case !st.PortForwarding:
		return ""
	case st.Port == nil || st.Port.Port == 0:
		msg := "no forwarded port yet"
		if st.Port != nil && st.Port.LastError != "" {
			msg += ": " + st.Port.LastError
		}
		return msg
	case time.Since(st.Port.BoundAt) > healthyBind:
		msg := fmt.Sprintf("port %d was last bound at %s", st.Port.Port, st.Port.BoundAt.Format(time.RFC3339))
		if st.Port.LastError != "" {
			msg += ": " + st.Port.LastError
		}
		return msg
	}
	return ""
}

// tunnelStatus reads wg0 from the kernel. Tests replace it.
var tunnelStatus = func() (netcfg.Status, error) {
	wg, err := netcfg.OpenWGDevices()
	if err != nil {
		return netcfg.Status{}, err
	}
	defer func() { _ = wg.Close() }()
	return (&netcfg.Tunnel{WG: wg}).Status()
}
