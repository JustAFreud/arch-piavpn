package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/api"
)

// socketPath is the core's command socket (internal/api). It is in the vpn
// container's own /run, so these commands work only there:
// docker compose exec vpn piavpn <command>.
var socketPath = "/run/piavpn/ctl.sock"

// commandTimeout is generous: "regions" may fetch PIA's server list.
const commandTimeout = 70 * time.Second

// runControl sends "stop", "start" or "reconnect" to the core and prints
// its answer.
func runControl(command string, stdout, stderr io.Writer) int {
	var answer struct {
		Message string `json:"message"`
	}
	if err := callCore(http.MethodPost, "/"+command, &answer); err != nil {
		fmt.Fprintln(stderr, "piavpn:", err)
		return 1
	}
	fmt.Fprintln(stdout, answer.Message)
	return 0
}

// runRegions prints PIA's regions ("piavpn regions").
func runRegions(stdout, stderr io.Writer) int {
	var answer struct {
		Regions []api.Region `json:"regions"`
	}
	if err := callCore(http.MethodGet, "/regions", &answer); err != nil {
		fmt.Fprintln(stderr, "piavpn:", err)
		return 1
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "REGION\tNAME\tPORT FORWARDING\tNOTE")
	for _, r := range answer.Regions {
		pf := "no"
		if r.PortForward {
			pf = "yes"
		}
		var note []string
		if r.Configured {
			note = append(note, "in PIA_REGIONS")
		}
		if r.Offline {
			note = append(note, "offline")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", printable(r.ID), printable(r.Name), pf, strings.Join(note, ", "))
	}
	_ = tw.Flush()
	return 0
}

// callCore makes one request to the core's command socket and decodes its
// JSON answer into out.
func callCore(method, path string, out any) error {
	return callCoreWithin(commandTimeout, method, path, out)
}

// callCoreWithin is callCore with its own time limit.
func callCoreWithin(timeout time.Duration, method, path string, out any) error {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
			},
			// One request, then close: a kept connection would hold one of
			// the socket's few slots until the server's idle timeout.
			DisableKeepAlives: true,
		},
	}
	// The host is a placeholder: the transport dials socketPath, whatever the URL.
	req, err := http.NewRequestWithContext(context.Background(), method, "http://piavpn"+path, nil) //nolint:gosec // fixed paths of our own socket
	if err != nil {
		return err
	}
	resp, err := client.Do(req) //nolint:gosec // see above
	if err != nil {
		return fmt.Errorf("cannot reach the gateway; run this in the vpn container while it is up (docker compose exec vpn piavpn ...): %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body := io.LimitReader(resp.Body, 1<<20)
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.NewDecoder(body).Decode(&e) != nil || e.Error == "" {
			return errors.New(resp.Status)
		}
		return errors.New(e.Error)
	}
	return json.NewDecoder(body).Decode(out)
}

// printable drops control characters, so text from PIA's list cannot
// rewrite the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}
