package main

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/preflight"
)

// Where the checks read from; tests replace these.
var (
	configSource = config.FromOS
	liveSystem   = preflight.Real
)

// setupReport is the result of checking the configuration and the container.
type setupReport struct {
	cfg       *config.Config // nil if the configuration is invalid
	cfgErrs   []error
	warnings  []string
	container []preflight.Problem
}

func (r setupReport) ok() bool { return r.cfg != nil && !preflight.HasErrors(r.container) }

// failing names what stops startup: "configuration" and the failing
// container checks, e.g. "configuration, dns".
func (r setupReport) failing() string {
	var names []string
	if r.cfg == nil {
		names = append(names, "configuration")
	}
	for _, p := range r.container {
		if p.Severity == preflight.Error && !slices.Contains(names, p.Check) {
			names = append(names, p.Check)
		}
	}
	return strings.Join(names, ", ")
}

// checkSetup loads the configuration and runs the preflight checks.
func checkSetup() setupReport {
	var r setupReport
	cfg, warnings, err := config.Load(configSource())
	r.warnings = warnings
	if err != nil {
		var joined interface{ Unwrap() []error }
		if errors.As(err, &joined) {
			r.cfgErrs = joined.Unwrap()
		} else {
			r.cfgErrs = []error{err}
		}
	}
	if cfg != nil {
		if errs := upstreamProblems(cfg); len(errs) > 0 {
			r.cfgErrs, cfg = append(r.cfgErrs, errs...), nil
		}
	}
	r.cfg = cfg
	r.container = preflight.Run(liveSystem())
	return r
}

// upstreamProblems refuses DNS servers that cannot work. The servers are
// reached through the tunnel, so they must be on the internet or, in plain
// mode, in PIA's own network; one on the LAN or on loopback never answers. In
// doh mode they are also piavpn's own resolvers while the tunnel is down,
// reached outside it through a firewall exception that opens only to internet
// addresses (docs/security.md, T35).
func upstreamProblems(cfg *config.Config) []error {
	var errs []error
	for _, u := range cfg.DNS.Upstreams {
		switch {
		case pia.IsPublicIPv4(u.Addr):
		case cfg.DNS.Mode == config.DNSModeDoH:
			errs = append(errs, fmt.Errorf("DNS_UPSTREAMS: %s is not an internet address; in doh mode piavpn also uses these servers outside the tunnel, which only internet addresses may be", u.Addr))
		case !pia.InTunnel(u.Addr):
			errs = append(errs, fmt.Errorf("DNS_UPSTREAMS: %s cannot be reached through the tunnel; use an internet address, or one of PIA's resolvers in 10.0.0.0/8", u.Addr))
		}
	}
	return errs
}

// runCheck prints every problem with its fix. Exit code 1 means piavpn
// cannot start. Run it with: docker compose run --rm vpn piavpn check
func runCheck(stdout io.Writer) int {
	r := checkSetup()

	fmt.Fprintln(stdout, "Configuration:")
	for _, e := range r.cfgErrs {
		fmt.Fprintf(stdout, "  error: %v\n", e)
	}
	for _, w := range r.warnings {
		fmt.Fprintf(stdout, "  warning: %s\n", w)
	}
	if r.cfg != nil {
		fmt.Fprintf(stdout, "  ok: regions %v, port forwarding %t, DNS %s via %s\n",
			r.cfg.PIA.Regions, r.cfg.PIA.PortForwarding, r.cfg.DNS.Mode, r.cfg.DNS.Provider)
	}

	fmt.Fprintln(stdout, "Container:")
	for _, p := range r.container {
		fmt.Fprintf(stdout, "  %s\n", p)
	}
	if len(r.container) == 0 {
		fmt.Fprintln(stdout, "  ok")
	}

	if !r.ok() {
		fmt.Fprintln(stdout, "\nFix the errors above, then run the check again.")
		return 1
	}
	return 0
}
