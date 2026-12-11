package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/dns"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

// configRecheck is how often a broken setup is checked again. The container
// stays up meanwhile: exiting would leave qBittorrent without a network.
const configRecheck = time.Hour

// retryDelay is how long to wait before retrying a failed firewall change.
var retryDelay = 5 * time.Second

// retryDelayForTest sets retryDelay and returns the previous value.
func retryDelayForTest(d time.Duration) time.Duration {
	old := retryDelay
	retryDelay = d
	return old
}

// runCore does the work ("piavpn core", started by runParent). It returns
// only when ctx is cancelled; on errors it reports and retries.
//
// Order matters: the closed firewall and the routing go in first (again, in
// case the core was restarted), before the configuration is even read. Then
// the setup is checked, the inbound ports open, and the supervisor brings
// the tunnel up. On exit nothing is removed, so the namespace stays closed.
func runCore(ctx context.Context, logOut io.Writer, recheck time.Duration) int {
	log := earlyLogger(logOut)

	ks := newKillSwitch()
	if !retry(ctx, log, "closing the network", func() error { return ks.Close(ctx) }) {
		return stopping(log)
	}
	log.Info("network closed: firewall and routing installed")
	go ks.Watch(ctx, log)

	for {
		r := checkSetup()
		if r.cfg != nil {
			log = newLogger(logOut, r.cfg.Log.Format, r.cfg.Log.Level)
		}
		logSetup(log, r)

		if !r.ok() {
			log.Error("setup checks failed; fix the problems above (run 'piavpn check' for a summary)", "next_check", recheck.String())
			publishStatus(log, supervisor.Status{State: supervisor.ConfigError, Since: time.Now(), LastError: "setup checks failed; run 'piavpn check'"})
			if !sleep(ctx, recheck) {
				return stopping(log)
			}
			continue
		}
		log.Info("setup checks passed", "regions", r.cfg.PIA.Regions)
		spec := firewallSpec(r.cfg)
		if !retry(ctx, log, "opening the inbound ports", func() error { return ks.Apply(ctx, spec) }) {
			return stopping(log)
		}
		log.Info("inbound ports open", "ports", spec.InboundPorts)

		var tunnel tunnelRunner
		if !retry(ctx, log, "preparing the tunnel", func() (err error) {
			tunnel, err = newTunnelRunner(r.cfg, spec, ks, log)
			return err
		}) {
			return stopping(log)
		}
		tunnel.Run(ctx) // until shutdown
		return stopping(log)
	}
}

func stopping(log *slog.Logger) int {
	log.Info("piavpn stopping; the firewall and routing stay in place")
	return 0
}

// retry runs fn until it succeeds or ctx ends, logging each failure. It
// reports whether fn succeeded.
func retry(ctx context.Context, log *slog.Logger, what string, fn func() error) bool {
	for {
		err := fn()
		if err == nil {
			return true
		}
		log.Error(what+" failed; retrying", "err", err, "in", retryDelay.String())
		if !sleep(ctx, retryDelay) {
			return false
		}
	}
}

func logSetup(log *slog.Logger, r setupReport) {
	for _, w := range r.warnings {
		log.Warn(w)
	}
	for _, e := range r.cfgErrs {
		log.Error("invalid configuration", "problem", e.Error())
	}
	for _, p := range r.container {
		logProblem(log, p.Severity.String(), p.Check, p.Message)
	}
}

func logProblem(log *slog.Logger, severity, check, msg string) {
	if severity == "error" {
		log.Error(msg, "check", check)
	} else {
		log.Warn(msg, "check", check)
	}
}

// sleep waits for d (forever if d < 0) and reports false if ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	if d < 0 {
		<-ctx.Done()
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func newLogger(w io.Writer, format string, level slog.Level) *slog.Logger {
	opts := &slog.HandlerOptions{Level: level}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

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

// healthyHandshake is the oldest handshake a working tunnel has: WireGuard
// re-handshakes every two minutes while the keepalive flows. The supervisor
// reconnects at the same age.
const healthyHandshake = 3 * time.Minute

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
	if !checkSetup().ok() {
		return "setup checks fail; run 'piavpn check'"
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
