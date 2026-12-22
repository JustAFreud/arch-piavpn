package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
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
// DNS answers through the tunnel, and the control API answers.
func healthProblem(ctx context.Context) string {
	r := checkSetup()
	if !r.ok() {
		return "setup checks fail (" + r.failing() + "); run 'piavpn check'"
	}
	if p := newKillSwitch().Problems(ctx, firewallSpec(r.cfg)); len(p) > 0 {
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
	if p := dnsProblem(ctx); p != "" {
		return p
	}
	return controlAPIProblem(ctx, r.cfg)
}

// controlAPITimeout bounds the control API's answer to the health check.
var controlAPITimeout = 3 * time.Second

// controlAPIProblem: the core answers on the control API. "piavpn run"
// holds its socket (ports.go), so the kernel accepts a connection even when
// no core serves it: only an answer shows one does. The request carries the
// API's credentials, if it has them, so it never counts as a refused
// client. Tests replace it.
var controlAPIProblem = func(ctx context.Context, cfg *config.Config) string {
	ctx, cancel := context.WithTimeout(ctx, controlAPITimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+controlAPIAddr.String()+"/v1/vpn/status", nil)
	if err != nil {
		return "control API: " + err.Error()
	}
	if cfg.ControlAPI.Username != "" {
		req.SetBasicAuth(cfg.ControlAPI.Username, cfg.ControlAPI.Password.Value())
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return "control API: no answer on " + controlAPIAddr.String() + " (" + err.Error() + ")"
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Sprintf("control API: answered HTTP %d", resp.StatusCode)
	}
	return ""
}

// dnsProblem: the namespace's resolver answers through the tunnel (a name
// no cache has, see dns.Canary). Tests replace it.
var dnsProblem = func(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := dns.Canary(ctx, dnsAddr.String()); err != nil {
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
