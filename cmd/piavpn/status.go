package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/api"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

// statusFile is where the core publishes the tunnel's state, for "piavpn
// health" and "piavpn status" (other processes). /run is a tmpfs, so a
// restarted container never reads a stale file.
var statusFile = "/run/piavpn/status.json"

// publishStatus writes the status atomically; failing to is only logged.
func publishStatus(log *slog.Logger, st supervisor.Status) {
	if err := writeStatus(statusFile, st); err != nil {
		log.Warn("could not write the status file", "path", statusFile, "err", err)
	}
}

func writeStatus(path string, st supervisor.Status) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // readable status, no secrets
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil { //nolint:gosec // readable status, no secrets
		return err
	}
	return os.Rename(tmp, path)
}

func readStatus(path string) (supervisor.Status, error) {
	var st supervisor.Status
	data, err := os.ReadFile(path) //nolint:gosec // a fixed path
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(data, &st)
}

// runStatus prints the tunnel's state ("piavpn status").
func runStatus(stdout, stderr io.Writer) int {
	st, err := readStatus(statusFile)
	if err != nil {
		fmt.Fprintln(stderr, "piavpn: no status yet; is the gateway running? ("+err.Error()+")")
		return 1
	}
	line := func(k, v string) {
		if v != "" && v != "invalid IP" && v != "invalid AddrPort" {
			fmt.Fprintf(stdout, "%-11s %s\n", k+":", v)
		}
	}
	line("state", string(st.State))
	line("since", st.Since.Local().Format(time.DateTime)+" ("+time.Since(st.Since).Round(time.Second).String()+" ago)")
	line("region", st.Region)
	line("server", st.Server)
	line("endpoint", st.Endpoint.String())
	line("tunnel ip", st.PeerIP.String())
	line("last error", st.LastError)
	switch {
	case st.Port != nil && st.Port.Port != 0:
		line("port", fmt.Sprintf("%d (bound %s ago, expires %s)", st.Port.Port,
			time.Since(st.Port.BoundAt).Round(time.Second), st.Port.Expires.Local().Format(time.DateOnly)))
	case st.PortForwarding && st.State == supervisor.Connected:
		line("port", "not forwarded yet")
	}
	if st.Port != nil {
		line("port error", st.Port.LastError)
	}
	if wg, err := tunnelStatus(); err == nil && wg.HasPeer {
		age := "never"
		if !wg.LastHandshake.IsZero() {
			age = time.Since(wg.LastHandshake).Round(time.Second).String() + " ago"
		}
		line("handshake", age)
	}
	printBlocked(stdout)
	if r, err := coreRuntime(); err == nil {
		line("runtime", fmt.Sprintf("%d goroutines, %.1f MiB heap, %d open files",
			r.Goroutines, float64(r.HeapBytes)/(1<<20), r.OpenFiles))
	}
	return 0
}

// blockedEgress reads what the kill switch dropped; tests replace it.
var blockedEgress = func(ctx context.Context) (firewall.Blocked, error) {
	return firewall.BlockedEgress(ctx, firewall.ExecRunner{})
}

// rawFramesDropped reads what the egress filter dropped; tests replace it.
var rawFramesDropped = func(ctx context.Context) (uint64, error) {
	return firewall.RawFramesDropped(ctx, firewall.ExecRunner{})
}

// statusDestinations is how many blocked destinations status lists.
const statusDestinations = 5

// coreRuntime asks the core for its resource use. Briefly: "piavpn status"
// must answer even when the core is busy or gone.
var coreRuntime = func() (api.Runtime, error) {
	var r api.Runtime
	return r, callCoreWithin(2*time.Second, http.MethodGet, "/runtime", &r)
}

// printBlocked shows how many packets the kill switch kept from leaving,
// and where the most of them were going: something in the namespace
// trying to get out shows up here.
func printBlocked(w io.Writer) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, err := blockedEgress(ctx)
	if err != nil {
		return // not in the gateway's namespace, or no firewall yet
	}
	fmt.Fprintf(w, "%-11s %d outgoing packets dropped since the firewall was last loaded\n", "blocked:", b.Packets)
	for i, d := range b.To {
		if i == statusDestinations {
			fmt.Fprintf(w, "%-11s and %d more destinations\n", "", len(b.To)-i)
			break
		}
		fmt.Fprintf(w, "%-11s %s %s/%d: %d\n", "", d.Addr, d.Proto, d.Port, d.Packets)
	}
	// Frames written to eth0 directly: only a container with NET_RAW can.
	if n, err := rawFramesDropped(ctx); err == nil && n > 0 {
		fmt.Fprintf(w, "%-11s %d frames written directly to eth0 dropped: a container in the vpn network has NET_RAW\n", "", n)
	}
}
