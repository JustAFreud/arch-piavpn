package main

import (
	"context"
	"io"
	"log/slog"
	"time"
)

// configRecheck is how often a broken setup is checked again. The container
// stays up meanwhile: exiting would leave qBittorrent without a network.
const configRecheck = time.Hour

// runDaemon is the container's main process ("piavpn run"). It returns only
// when ctx is cancelled (SIGTERM/SIGINT).
//
// Today it validates the setup and waits. The fail-closed firewall, the
// tunnel and the supervisor are added in the following milestones; the
// firewall will be installed before anything else, including this check.
func runDaemon(ctx context.Context, logOut io.Writer, recheck time.Duration) int {
	log := slog.New(slog.NewTextHandler(logOut, nil))
	log.Info("piavpn starting", "version", version)

	for {
		r := checkSetup()
		if r.cfg != nil {
			log = newLogger(logOut, r.cfg.Log.Format, r.cfg.Log.Level)
		}
		for _, w := range r.warnings {
			log.Warn(w)
		}
		for _, e := range r.cfgErrs {
			log.Error("invalid configuration", "problem", e.Error())
		}
		for _, p := range r.container {
			logProblem(log, p.Severity.String(), p.Check, p.Message)
		}

		wait := recheck
		if r.ok() {
			log.Info("setup checks passed", "regions", r.cfg.PIA.Regions)
			wait = -1 // nothing more to do until shutdown
		} else {
			log.Error("setup checks failed; fix the problems above (run 'piavpn check' for a summary)", "next_check", recheck.String())
		}

		if !sleep(ctx, wait) {
			log.Info("piavpn stopping")
			return 0
		}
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
// healthy. It currently re-runs the setup checks; tunnel, port and DNS
// checks join it as those parts are built.
func runHealth(stderr io.Writer) int {
	r := checkSetup()
	if r.ok() {
		return 0
	}
	// Docker reads only the exit code; the message is for "docker inspect".
	_, _ = io.WriteString(stderr, "unhealthy: setup checks fail; run 'piavpn check'\n")
	return 1
}
