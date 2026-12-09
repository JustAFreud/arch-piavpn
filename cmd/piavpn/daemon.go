package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"time"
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

// runDaemon is the container's main process ("piavpn run"). It returns only
// when ctx is cancelled (SIGTERM/SIGINT); on errors it reports and retries.
//
// Order matters: the closed firewall and the routing go in first, before the
// configuration is even read, because Docker may start qBittorrent at the
// same moment (it ignores start order after a reboot). On exit nothing is
// removed, so the namespace stays closed.
func runDaemon(ctx context.Context, logOut io.Writer, recheck time.Duration) int {
	log := slog.New(slog.NewTextHandler(logOut, nil))
	log.Info("piavpn starting", "version", version)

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
			if !sleep(ctx, recheck) {
				return stopping(log)
			}
			continue
		}
		log.Info("setup checks passed", "regions", r.cfg.PIA.Regions)
		spec := firewallSpec(r.cfg)
		if !retry(ctx, log, "opening the inbound ports", func() error { return ks.Open(ctx, spec) }) {
			return stopping(log)
		}
		log.Info("inbound ports open", "ports", spec.InboundPorts)
		sleep(ctx, -1) // nothing more until shutdown; the tunnel comes later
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
// routing; tunnel, port and DNS checks join it as those parts are built.
// Docker reads only the exit code; the message is for "docker inspect".
func runHealth(ctx context.Context, stderr io.Writer) int {
	if !checkSetup().ok() {
		_, _ = io.WriteString(stderr, "unhealthy: setup checks fail; run 'piavpn check'\n")
		return 1
	}
	if p := newKillSwitch().Problems(ctx); len(p) > 0 {
		_, _ = io.WriteString(stderr, "unhealthy: "+strings.Join(p, "; ")+"\n")
		return 1
	}
	return 0
}
