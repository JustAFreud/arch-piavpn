package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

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
	line("tls", st.TLSMode)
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
	return 0
}
