package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
)

// watchInterval is how often the firewall and routing are checked for drift.
const watchInterval = 30 * time.Second

// killSwitch is the fail-closed network: the firewall plus policy routing.
// It is an interface so the daemon can be tested without root.
type killSwitch interface {
	// Close installs the fully closed firewall and the routing.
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
	return &systemKillSwitch{fw: firewall.New(firewall.ExecRunner{}), nl: netcfg.SystemNetlink{}}
}

type systemKillSwitch struct {
	fw *firewall.Firewall
	nl netcfg.Netlink
}

func (k *systemKillSwitch) Close(ctx context.Context) error {
	if err := k.fw.Apply(ctx, firewall.Spec{}); err != nil {
		return err
	}
	return netcfg.Ensure(k.nl)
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
	return append(firewall.VerifyLive(ctx, firewall.ExecRunner{}), netcfg.Check(k.nl)...)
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
