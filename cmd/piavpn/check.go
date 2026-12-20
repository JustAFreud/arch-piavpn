package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/preflight"
)

// Where the checks read from; tests replace these.
var (
	configSource = config.FromOS
	liveSystem   = func() preflight.System { return preflight.Real(os.DirFS("/")) }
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
		if errs := bootstrapProblems(cfg); len(errs) > 0 {
			r.cfgErrs, cfg = append(r.cfgErrs, errs...), nil
		}
	}
	r.cfg = cfg
	r.container = preflight.Run(liveSystem())
	return r
}

// bootstrapProblems refuses DoH servers that are not on the internet. In doh
// mode the configured servers are also piavpn's own resolvers while the
// tunnel is down, reached outside it through a firewall exception; that
// exception opens only to internet addresses (docs/security.md, T35), and a
// server on the LAN could not be reached through the tunnel either.
func bootstrapProblems(cfg *config.Config) []error {
	var errs []error
	for _, u := range cfg.DNS.BootstrapUpstreams() {
		if !pia.IsPublicIPv4(u.Addr) {
			errs = append(errs, fmt.Errorf("DNS_UPSTREAMS: %s is not an internet address; in doh mode piavpn also uses these servers outside the tunnel, which only internet addresses may be", u.Addr))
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
		fmt.Fprintf(stdout, "  %s: %s: %s\n", p.Severity, p.Check, p.Message)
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
