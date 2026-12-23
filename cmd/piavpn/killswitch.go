package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
)

// watchInterval is how often the firewall and routing are checked for drift.
const watchInterval = 30 * time.Second

// errNetworkOpen means neither layer of the kill switch could be installed,
// and none is in the kernel from before: the namespace has Docker's default
// route and no firewall.
var errNetworkOpen = errors.New("neither the routing nor the firewall is in place")

// errNoFirewall means the firewall could not be installed and none is in the
// kernel from before, but the routing holds. That keeps traffic from the
// internet, not from the Docker network, nor from what answers there for
// internet addresses.
var errNoFirewall = errors.New("only the routing is in place")

// killSwitch is the fail-closed network: the firewall plus policy routing.
// It is an interface so the daemon can be tested without root.
type killSwitch interface {
	// Close installs the routing, the fully closed firewall and, where the
	// kernel can load it, the egress filter. Nothing is open to the LAN. It
	// logs when the routing is in, which is when traffic is first held in.
	// An error wrapping errNetworkOpen means nothing holds traffic in, and
	// one wrapping errNoFirewall that only the routing does.
	Close(ctx context.Context, log *slog.Logger) error
	// Apply applies a firewall spec (inbound ports, tunnel, ...), and the
	// routing its inbound ports need.
	Apply(ctx context.Context, spec firewall.Spec) error
	// Watch restores the firewall, egress filter and routing whenever they
	// drift, and logs frames the egress filter dropped.
	Watch(ctx context.Context, log *slog.Logger)
	// Problems checks the live firewall and routing against their
	// invariants, without needing state (used by the health check, which
	// passes what the configuration opens), and reports a repair the
	// watchdog could not make in its last round.
	Problems(ctx context.Context, opened firewall.Spec) []string
}

var newKillSwitch = func() killSwitch {
	return newSystemKillSwitch(firewall.ExecRunner{}, &netcfg.SystemNetlink{})
}

// repairFailedFile holds why the watchdog's last round could not restore a
// layer, while it keeps failing; the health check (another process) reports
// it. /run is a tmpfs, so a restarted container starts without it.
const repairFailedFile = "/run/piavpn/repair-failed"

func newSystemKillSwitch(nft firewall.Runner, nl netcfg.Netlink) *systemKillSwitch {
	return &systemKillSwitch{fw: firewall.New(nft), nft: nft, nl: nl, repairFile: repairFailedFile}
}

type systemKillSwitch struct {
	fw         *firewall.Firewall
	nft        firewall.Runner
	nl         netcfg.Netlink
	repairFile string

	routing sync.Mutex     // held while the routing is checked or changed
	inbound netcfg.Inbound // what the routing was last asked to open
	stale   bool           // that has not been installed yet
}

// openInbound installs the routing for in, unless it already is.
func (k *systemKillSwitch) openInbound(in netcfg.Inbound) error {
	k.routing.Lock()
	defer k.routing.Unlock()
	if !in.Equal(k.inbound) {
		k.inbound, k.stale = in, true
	}
	if !k.stale {
		return nil
	}
	return k.ensureRouting()
}

// ensureRouting installs the routing; k.routing must be held.
func (k *systemKillSwitch) ensureRouting() error {
	err := netcfg.Ensure(k.nl, k.inbound)
	k.stale = err != nil
	return err
}

// repairRouting restores the routing if it drifted, and returns the error if
// that failed.
func (k *systemKillSwitch) repairRouting(log *slog.Logger) error {
	k.routing.Lock()
	defer k.routing.Unlock()
	p := netcfg.Check(k.nl, k.inbound)
	if len(p) == 0 {
		return nil
	}
	log.Error("routing drift detected; restoring it", "problems", p)
	if err := k.ensureRouting(); err != nil {
		log.Error("restoring routing failed; will retry", "err", err)
		return err
	}
	return nil
}

func inboundOf(spec firewall.Spec) netcfg.Inbound {
	return netcfg.Inbound{Ports: spec.InboundPorts, Sources: spec.WebUISources}
}

// Close installs both layers, each even if the other fails. Routing goes
// first: it needs no nft, and on its own it keeps every unmarked packet from
// the internet (the Docker network stays reachable). So a host whose kernel
// cannot load the firewall still gets a closed namespace, not an open one.
// Then the egress filter, for frames that bypass both layers, on kernels
// that can load it.
func (k *systemKillSwitch) Close(ctx context.Context, log *slog.Logger) error {
	var errs []error
	k.routing.Lock()
	k.inbound = netcfg.Inbound{}
	routingErr := k.ensureRouting()
	k.routing.Unlock()
	if routingErr != nil {
		errs = append(errs, fmt.Errorf("routing: %w", routingErr))
	} else {
		log.Info("routing installed: nothing can reach the internet")
	}
	firewallErr := k.fw.Apply(ctx, firewall.Spec{})
	if firewallErr != nil {
		errs = append(errs, fmt.Errorf("firewall: %w", firewallErr))
	}
	if firewall.EgressSupported(ctx, k.nft) == nil {
		if err := firewall.ApplyEgress(ctx, k.nft); err != nil {
			errs = append(errs, fmt.Errorf("egress filter: %w", err))
		}
	}
	err := errors.Join(errs...)
	// A layer that could not be installed may be in the kernel already, from
	// an earlier run.
	switch {
	case firewallErr == nil || len(firewall.VerifyLive(ctx, k.nft)) == 0:
		return err
	case routingErr == nil || len(netcfg.Check(k.nl, netcfg.Inbound{})) == 0:
		return fmt.Errorf("%w: %w", errNoFirewall, err)
	default:
		return fmt.Errorf("%w: %w", errNetworkOpen, err)
	}
}

func (k *systemKillSwitch) Apply(ctx context.Context, spec firewall.Spec) error {
	if err := k.openInbound(inboundOf(spec)); err != nil {
		return fmt.Errorf("routing for the inbound ports: %w", err)
	}
	return k.fw.Apply(ctx, spec)
}

func (k *systemKillSwitch) Watch(ctx context.Context, log *slog.Logger) {
	if err := firewall.EgressSupported(ctx, k.nft); err != nil {
		log.Warn("this kernel cannot load the egress filter, so frames written directly to eth0 are not dropped; "+
			"no container in the vpn network may have NET_RAW (see README)", "err", err)
	}
	k.recordRepairs(log, nil) // a new watchdog: nothing has failed yet
	t := time.NewTicker(watchInterval)
	defer t.Stop()
	var rawFrames uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rawFrames = k.watchRound(ctx, log, rawFrames)
		}
	}
}

// watchRound is one round of the watchdog: it restores each layer that
// drifted, logs raw frames dropped since the last round (rawFrames is their
// count then; the new count is returned), and records the repairs that
// failed, for the health check.
func (k *systemKillSwitch) watchRound(ctx context.Context, log *slog.Logger, rawFrames uint64) uint64 {
	var failed []error
	if _, err := k.fw.Repair(ctx, log); err != nil {
		failed = append(failed, fmt.Errorf("firewall: %w", err))
	}
	if err := k.repairEgress(ctx, log); err != nil {
		failed = append(failed, fmt.Errorf("egress filter: %w", err))
	}
	rawFrames = k.watchRawFrames(ctx, log, rawFrames)
	if err := k.repairRouting(log); err != nil {
		failed = append(failed, fmt.Errorf("routing: %w", err))
	}
	k.recordRepairs(log, failed)
	return rawFrames
}

// recordRepairs writes the failed repairs of a round to repairFile, or
// removes it when there were none. A repair that succeeds within its round
// never reaches the file, so health does not flap on drift that is fixed.
func (k *systemKillSwitch) recordRepairs(log *slog.Logger, failed []error) {
	if len(failed) == 0 {
		if err := os.Remove(k.repairFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Warn("could not remove the repair status file", "path", k.repairFile, "err", err)
		}
		return
	}
	err := os.MkdirAll(filepath.Dir(k.repairFile), 0o755) //nolint:gosec // readable status, no secrets
	if err == nil {
		tmp := k.repairFile + ".tmp"
		if err = os.WriteFile(tmp, []byte(errors.Join(failed...).Error()), 0o644); err == nil { //nolint:gosec // readable status, no secrets
			err = os.Rename(tmp, k.repairFile)
		}
	}
	if err != nil {
		log.Warn("could not write the repair status file", "path", k.repairFile, "err", err)
	}
}

// repairProblem is the watchdog's last failed repair, if any.
func (k *systemKillSwitch) repairProblem() string {
	data, err := os.ReadFile(k.repairFile)
	if err != nil || len(data) == 0 {
		return ""
	}
	const max = 500
	msg := strings.ReplaceAll(strings.TrimSpace(string(data)), "\n", "; ")
	if len(msg) > max {
		msg = msg[:max] + "..."
	}
	return "the watchdog cannot restore the kill switch: " + msg
}

// repairEgress restores the egress filter if it changed or went missing,
// on kernels that can load it, and returns the error if that failed.
func (k *systemKillSwitch) repairEgress(ctx context.Context, log *slog.Logger) error {
	problems := firewall.VerifyEgressLive(ctx, k.nft)
	if len(problems) == 0 || firewall.EgressSupported(ctx, k.nft) != nil {
		return nil
	}
	log.Error("egress filter drift detected; restoring it", "problems", problems)
	if err := firewall.ApplyEgress(ctx, k.nft); err != nil {
		log.Error("restoring the egress filter failed; will retry", "err", err)
		return err
	}
	log.Info("egress filter restored")
	return nil
}

// watchRawFrames logs when the egress filter has dropped frames since the
// last check, and returns its count. Only a process with NET_RAW can write
// them, so a container in the vpn network has it and uses it.
func (k *systemKillSwitch) watchRawFrames(ctx context.Context, log *slog.Logger, before uint64) uint64 {
	n, err := firewall.RawFramesDropped(ctx, k.nft)
	if err != nil {
		return before
	}
	if n > before {
		log.Error("dropped frames written directly to eth0, around the kill switch: a container in the vpn network has NET_RAW; "+
			"give every container there cap_drop: [NET_RAW] (see README)", "frames", n-before)
	}
	return n
}

func (k *systemKillSwitch) Problems(ctx context.Context, opened firewall.Spec) []string {
	problems := append(firewall.VerifyLive(ctx, k.nft), netcfg.Check(k.nl, inboundOf(opened))...)
	if p := firewall.VerifyEgressLive(ctx, k.nft); len(p) > 0 && firewall.EgressSupported(ctx, k.nft) == nil {
		problems = append(problems, p...)
	}
	if p := k.repairProblem(); p != "" {
		problems = append(problems, p)
	}
	return problems
}

// firewallSpec is what the configuration opens: the WebUI and any extra
// inbound ports, from the allowed networks. The tunnel's parts are added
// once it exists.
func firewallSpec(cfg *config.Config) firewall.Spec {
	return firewall.Spec{
		InboundPorts: append([]uint16{cfg.Network.WebUIPort}, cfg.Network.InboundPorts...),
		WebUISources: cfg.Network.WebUIAllowedCIDRs,
	}
}
