package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/preflight"
)

// Where "check" reads from; tests replace these.
var (
	configSource = config.FromOS
	liveSystem   = func() preflight.System { return preflight.Real(os.DirFS("/")) }
)

// runCheck validates the configuration and the container setup, printing
// every problem with its fix. Exit code 1 means piavpn cannot start.
// Run it with: docker compose run --rm vpn piavpn check
func runCheck(stdout io.Writer) int {
	failed := false

	fmt.Fprintln(stdout, "Configuration:")
	cfg, err := config.Load(configSource())
	if err != nil {
		failed = true
		var joined interface{ Unwrap() []error }
		if errors.As(err, &joined) {
			for _, e := range joined.Unwrap() {
				fmt.Fprintf(stdout, "  error: %v\n", e)
			}
		} else {
			fmt.Fprintf(stdout, "  error: %v\n", err)
		}
	} else {
		for _, w := range cfg.Warnings {
			fmt.Fprintf(stdout, "  warning: %s\n", w)
		}
		fmt.Fprintf(stdout, "  ok: regions %v, port forwarding %t, DNS %s via %s\n",
			cfg.PIA.Regions, cfg.PIA.PortForwarding, cfg.DNS.Mode, cfg.DNS.Provider)
	}

	fmt.Fprintln(stdout, "Container:")
	problems := preflight.Run(liveSystem())
	for _, p := range problems {
		fmt.Fprintf(stdout, "  %s: %s: %s\n", p.Severity, p.Check, p.Message)
	}
	if preflight.HasErrors(problems) {
		failed = true
	} else if len(problems) == 0 {
		fmt.Fprintln(stdout, "  ok")
	}

	if failed {
		fmt.Fprintln(stdout, "\nFix the errors above, then run the check again.")
		return 1
	}
	return 0
}
