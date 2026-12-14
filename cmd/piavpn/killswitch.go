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
	// Close installs the routing and the fully closed firewall. An error
	// wrapping errNetworkOpen means nothing holds traffic in.
	Close(ctx context.Context) error
	// Apply applies a firewall spec (inbound ports, tunnel, ...).
	Apply(ctx context.Context, spec firewall.Spec) error
	// Watch restores the firewall and routing whenever they drift.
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
func (k *systemKillSwitch) Close(ctx context.Context) error {
	var errs []error
	if err := netcfg.Ensure(k.nl); err != nil {
		errs = append(errs, fmt.Errorf("routing: %w", err))
	}
	if err := k.fw.Apply(ctx, firewall.Spec{}); err != nil {
		errs = append(errs, fmt.Errorf("firewall: %w", err))
	}
	switch {
	case len(errs) == 0:
		return nil
	case len(errs) == 2 && !k.anyLayerHolds(ctx):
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
	t := time.NewTicker(watchInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			k.fw.Repair(ctx, log)
			if p := netcfg.Check(k.nl); len(p) > 0 {
				log.Error("routing drift detected; restoring it", "problems", p)
				if err := netcfg.Ensure(k.nl); err != nil {
					log.Error("restoring routing failed; will retry", "err", err)
				}
			}
		}
	}
}

func (k *systemKillSwitch) Problems(ctx context.Context) []string {
	return append(firewall.VerifyLive(ctx, k.nft), netcfg.Check(k.nl)...)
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
