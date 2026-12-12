// Command piavpn is the arch-piavpn VPN gateway: it keeps a PIA WireGuard
// tunnel up, enforces the kill switch, manages port forwarding and DNS, and
// serves the local control API used by qBittorrent.
//
// The subcommands are listed in usage below; docs/architecture.md explains
// how they fit together.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches a subcommand and returns the process exit code.
// It takes its output streams as arguments so it can be tested.
func run(args []string, stdout, stderr io.Writer) int {
	// The image's entrypoint is piavpn, so "docker compose run vpn piavpn
	// check", written like "docker compose exec vpn piavpn status", passes
	// the name once more.
	if len(args) > 0 && args[0] == "piavpn" {
		args = args[1:]
	}
	if len(args) == 0 {
		usage(stderr)
		return 2
	}

	switch args[0] {
	case "run":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		return runParent(ctx, stdout)
	case "core":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		return runCore(ctx, stdout, configRecheck)
	case "status":
		return runStatus(stdout, stderr)
	case "health":
		return runHealth(context.Background(), stderr)
	case "stop", "start", "reconnect":
		return runControl(args[0], stdout, stderr)
	case "regions":
		return runRegions(stdout, stderr)
	case "check":
		return runCheck(stdout)
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "piavpn: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: piavpn <command>

Commands:
  run       Run the VPN gateway (the container's main process)
  core      The gateway's work, started and restarted by "run"; not run directly
  status    Show the tunnel's state
  reconnect Reconnect now, to another server of the region (the forwarded port changes)
  stop      Take the tunnel down; the network stays closed until "start"
  start     Connect again after "stop" (to another server)
  regions   List PIA's regions, which support port forwarding, and which are in PIA_REGIONS
  health    Exit 0 if healthy (used by the container health check)
  check     Check the configuration and container setup, and explain any problem
  version   Print the version
  help      Show this help
`)
}
