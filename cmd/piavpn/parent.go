package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Restarting the core: quickly at first, then at most once a minute. A core
// that ran for a while before exiting starts the backoff over.
var (
	coreBackoffMin  = time.Second
	coreBackoffMax  = time.Minute
	coreStableAfter = 5 * time.Minute
	coreStopTimeout = 10 * time.Second
)

// firewallTries is how often the parent tries to install the firewall, with
// retryDelay in between, before it gives up and exits.
const firewallTries = 3

// coreProcess is a running "piavpn core".
type coreProcess interface {
	Wait() error
	Signal(sig os.Signal) error
}

// startCore starts "piavpn core" with the same environment and output, and
// hands it piavpn's own sockets (ports.go) as file descriptors 3 onwards.
var startCore = func(out io.Writer, sockets []*os.File) (coreProcess, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "core") //nolint:gosec // our own binary; it is stopped with signals, not a context
	cmd.Stdout, cmd.Stderr = out, out
	cmd.ExtraFiles = sockets
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return execProcess{cmd}, nil
}

type execProcess struct{ cmd *exec.Cmd }

func (p execProcess) Wait() error                { return p.cmd.Wait() }
func (p execProcess) Signal(sig os.Signal) error { return p.cmd.Process.Signal(sig) }

// runParent is the container's main process ("piavpn run"): a small
// watchdog that takes piavpn's own ports and closes the network first, then
// runs the core and restarts it whenever it exits, handing each core the
// same sockets (ports.go). It never exits on errors: without it the container would
// stop and leave qBittorrent with no network. The one exception is a network
// it cannot close: at once if neither layer goes in (no NET_ADMIN, say), and
// after firewallTries if the firewall does not (no nf_tables on the host).
// Then exiting is the safe choice, because Docker removes the namespace's
// interface when the container stops, so nothing can use the network that
// is open, or held by the routing alone. On shutdown it stops
// the core and leaves the firewall and routing in place, so the namespace
// stays closed.
func runParent(ctx context.Context, logOut io.Writer) int {
	// piavpn's own ports, before anything else: Docker may start another
	// container in this namespace at the same moment, and any program there
	// may bind a port that is free (ports.go). This takes microseconds.
	sockets, bindErr := bindOwnSockets()
	log := earlyLogger(logOut)
	log.Info("piavpn starting", "version", version)
	if testBuild {
		log.Warn("TEST BUILD: this piavpn trusts the fake PIA of the end-to-end tests, not the real one")
	}

	// Then close the network, before the configuration is read: Docker may
	// start qBittorrent at the same moment.
	ks := newKillSwitch()
	for try := 1; ; try++ {
		err := ks.Close(ctx, log)
		if err == nil {
			break
		}
		if errors.Is(err, errNetworkOpen) {
			log.Error("cannot close the network: exiting, so that nothing can use it open", "err", err)
			return 1
		}
		if errors.Is(err, errNoFirewall) && try >= firewallTries {
			log.Error("cannot install the firewall: exiting, so that nothing uses a network that only the routing closes",
				"err", err, "tries", try)
			return 1
		}
		log.Error("closing the network failed; retrying, while the layer that is in place keeps traffic in",
			"err", err, "in", retryDelay.String())
		if !sleep(ctx, retryDelay) {
			return stopping(log)
		}
	}
	log.Info("network closed: firewall and routing installed")

	// A port taken first stays useless to whoever took it (the firewall
	// gives its traffic only to piavpn's sockets), but piavpn cannot serve
	// DNS or the control API until it is free; the core waits for it.
	for bindErr != nil {
		log.Error("cannot hold piavpn's own ports (DNS on "+dnsAddr.String()+", the control API on "+controlAPIAddr.String()+
			"); another program in this network may hold one. Retrying, with the network closed",
			"err", bindErr, "in", retryDelay.String())
		if !sleep(ctx, retryDelay) {
			return stopping(log)
		}
		sockets, bindErr = bindOwnSockets()
	}
	defer sockets.Close()
	log.Info("holding piavpn's own ports", "dns", dnsAddr.String(), "control_api", controlAPIAddr.String())

	backoff := coreBackoffMin
	for {
		started := time.Now()
		if p, err := startCore(logOut, sockets.files()); err != nil {
			log.Error("starting the core failed", "err", err)
		} else if stopped := superviseCore(ctx, log, p); stopped {
			return stopping(log)
		}
		if time.Since(started) > coreStableAfter {
			backoff = coreBackoffMin
		}
		log.Warn("restarting the core", "in", backoff.String())
		if !sleep(ctx, backoff) {
			return stopping(log)
		}
		backoff = min(backoff*2, coreBackoffMax)
	}
}

// superviseCore waits for the core to exit. On shutdown it stops the core
// (SIGTERM, then SIGKILL) and reports true.
func superviseCore(ctx context.Context, log *slog.Logger, p coreProcess) (stopped bool) {
	exited := make(chan error, 1)
	go func() { exited <- p.Wait() }()
	select {
	case err := <-exited:
		log.Error("the core exited", "err", err)
		return false
	case <-ctx.Done():
		_ = p.Signal(syscall.SIGTERM)
		select {
		case err := <-exited:
			log.Info("the core stopped", "err", err)
		case <-time.After(coreStopTimeout):
			log.Warn("the core did not stop in time; killing it")
			_ = p.Signal(syscall.SIGKILL)
			log.Info("the core stopped", "err", <-exited)
		}
		return true
	}
}

// earlyLogger is for what is logged before the configuration is read (all
// of the parent's lines): it honours LOG_FORMAT=json alone, so every line
// has the same format; the level and validation come with the configuration.
func earlyLogger(w io.Writer) *slog.Logger {
	if os.Getenv("LOG_FORMAT") == "json" {
		return slog.New(slog.NewJSONHandler(w, nil))
	}
	return slog.New(slog.NewTextHandler(w, nil))
}
