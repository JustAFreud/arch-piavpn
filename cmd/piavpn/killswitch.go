package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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

// killSwitch is the fail-closed network: the firewall plus policy routing.
// It is an interface so the daemon can be tested without root.
type killSwitch interface {
	// Close installs the routing, the fully closed firewall and, where the
	// kernel can load it, the egress filter. An error wrapping
	// errNetworkOpen means nothing holds traffic in.
	Close(ctx context.Context) error
	// Apply applies a firewall spec (inbound ports, tunnel, ...).
	Apply(ctx context.Context, spec firewall.Spec) error
	// Watch restores the firewall, egress filter and routing whenever they
	// drift, and logs frames the egress filter dropped.
	Watch(ctx context.Context, log *slog.Logger)
	// Problems checks the live firewall and routing against their
	// invariants, without needing state (used by the health check).
	Problems(ctx context.Context) []string
}

var newKillSwitch = func() killSwitch {
	return newSystemKillSwitch(firewall.ExecRunner{}, netcfg.SystemNetlink{})
}

func newSystemKillSwitch(nft firewall.Runner, nl netcfg.Netlink) *systemKillSwitch {
	return &systemKillSwitch{fw: firewall.New(nft), nft: nft, nl: nl}
}

type systemKillSwitch struct {
	fw  *firewall.Firewall
	nft firewall.Runner
	nl  netcfg.Netlink
}

// Close installs both layers, each even if the other fails. Routing goes
// first: it needs no nft, and on its own it keeps every unmarked packet from
// the internet (the Docker network stays reachable). So a host whose kernel
// cannot load the firewall still gets a closed namespace, not an open one.
// Then the egress filter, for frames that bypass both layers, on kernels
// that can load it.
func (k *systemKillSwitch) Close(ctx context.Context) error {
	var errs []error
	routingErr := netcfg.Ensure(k.nl)
	if routingErr != nil {
		errs = append(errs, fmt.Errorf("routing: %w", routingErr))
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
	switch {
	case len(errs) == 0:
		return nil
	case routingErr != nil && firewallErr != nil && !k.anyLayerHolds(ctx):
		return fmt.Errorf("%w: %w", errNetworkOpen, errors.Join(errs...))
	default:
		return errors.Join(errs...)
	}
}

// anyLayerHolds reports whether the firewall or the routing in the kernel,
// perhaps left by an earlier run, keeps traffic in.
func (k *systemKillSwitch) anyLayerHolds(ctx context.Context) bool {
	return len(firewall.VerifyLive(ctx, k.nft)) == 0 || len(netcfg.Check(k.nl)) == 0
}

func (k *systemKillSwitch) Apply(ctx context.Context, spec firewall.Spec) error {
	return k.fw.Apply(ctx, spec)
}

func (k *systemKillSwitch) Watch(ctx context.Context, log *slog.Logger) {
	if err := firewall.EgressSupported(ctx, k.nft); err != nil {
		log.Warn("this kernel cannot load the egress filter, so frames written directly to eth0 are not dropped; "+
			"no container in the vpn network may have NET_RAW (see README)", "err", err)
	}
	t := time.NewTicker(watchInterval)
	defer t.Stop()
	var rawFrames uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			k.fw.Repair(ctx, log)
			k.repairEgress(ctx, log)
			rawFrames = k.watchRawFrames(ctx, log, rawFrames)
			if p := netcfg.Check(k.nl); len(p) > 0 {
				log.Error("routing drift detected; restoring it", "problems", p)
				if err := netcfg.Ensure(k.nl); err != nil {
					log.Error("restoring routing failed; will retry", "err", err)
				}
			}
		}
	}
}

// repairEgress restores the egress filter if it changed or went missing,
// on kernels that can load it.
func (k *systemKillSwitch) repairEgress(ctx context.Context, log *slog.Logger) {
	problems := firewall.VerifyEgressLive(ctx, k.nft)
	if len(problems) == 0 || firewall.EgressSupported(ctx, k.nft) != nil {
		return
	}
	log.Error("egress filter drift detected; restoring it", "problems", problems)
	if err := firewall.ApplyEgress(ctx, k.nft); err != nil {
		log.Error("restoring the egress filter failed; will retry", "err", err)
		return
	}
	log.Info("egress filter restored")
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

func (k *systemKillSwitch) Problems(ctx context.Context) []string {
	problems := append(firewall.VerifyLive(ctx, k.nft), netcfg.Check(k.nl)...)
	if p := firewall.VerifyEgressLive(ctx, k.nft); len(p) > 0 && firewall.EgressSupported(ctx, k.nft) == nil {
		problems = append(problems, p...)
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
