package main

import (
	"context"
	"io"
	stdlog "log"
	"log/slog"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/preflight"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

// configRecheck is how often a broken setup is checked again. The container
// stays up meanwhile: exiting would leave qBittorrent without a network.
const configRecheck = time.Hour

// retryDelay is how long to wait before retrying a failed firewall change.
var retryDelay = 5 * time.Second

// runCore does the work ("piavpn core", started by runParent). It returns
// only when ctx is cancelled; on errors it reports and retries.
//
// Order matters: the closed firewall and the routing go in first (again, in
// case the core was restarted), before the configuration is even read. Then
// the setup is checked, the inbound ports open, and the supervisor brings
// the tunnel up. On exit nothing is removed, so the namespace stays closed.
func runCore(ctx context.Context, logOut io.Writer, recheck time.Duration) int {
	log := earlyLogger(logOut)
	// Go's HTTP client quotes in the standard log what a server sends without
	// being asked. From a DNS upstream, that can hold a query's name. piavpn
	// logs its own failures, without it.
	stdlog.SetOutput(io.Discard)
	sockets, err := inheritedSockets()
	if err != nil {
		log.Error("cannot serve DNS and the control API", "err", err)
		return 1
	}
	defer sockets.Close()

	ks := newKillSwitch()
	if !retry(ctx, log, "closing the network", func() error { return ks.Close(ctx, log) }) {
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
			tunnel, err = newTunnelRunner(r.cfg, spec, ks, sockets, log)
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
		logProblem(log, p)
	}
}

func logProblem(log *slog.Logger, p preflight.Problem) {
	if p.Severity == preflight.Error {
		log.Error(p.Message, "check", p.Check)
	} else {
		log.Warn(p.Message, "check", p.Check)
	}
}

// sleep waits for d and reports false if ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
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
