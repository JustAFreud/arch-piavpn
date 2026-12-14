package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/netcfg"
	"github.com/JustAFreud/arch-piavpn/internal/portforward"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

func TestHealth(t *testing.T) {
	good := map[string]string{"PIA_REGIONS": "uk"}
	connected := &supervisor.Status{State: supervisor.Connected}
	fresh := netcfg.Status{HasPeer: true, LastHandshake: time.Now().Add(-time.Minute)}
	withPort := func(p *portforward.Status) *supervisor.Status {
		return &supervisor.Status{State: supervisor.Connected, PortForwarding: true, Port: p}
	}
	tests := []struct {
		name     string
		env      map[string]string
		capEff   string
		problems []string
		status   *supervisor.Status // nil: no status file
		wg       netcfg.Status
		wgErr    error
		want     string // "" means healthy
	}{
		{"healthy", good, "0000000000001000", nil, connected, fresh, nil, ""},
		{"bad config", nil, "0000000000001000", nil, connected, fresh, nil, "setup checks fail (configuration)"},
		{"no NET_ADMIN", good, "0000000000000000", nil, connected, fresh, nil, "setup checks fail (capabilities)"},
		{"firewall broken", good, "0000000000001000", []string{"chain output must be ..."}, connected, fresh, nil, "chain output"},
		{"starting", good, "0000000000001000", nil, nil, fresh, nil, "no status yet"},
		{"connecting", good, "0000000000001000", nil, &supervisor.Status{State: supervisor.Connecting, LastError: "addKey: 503"}, fresh, nil, "CONNECTING: addKey: 503"},
		{"core died, wg0 gone", good, "0000000000001000", nil, connected, netcfg.Status{}, errors.New("reading wg0: file does not exist"), "reading wg0"},
		{"no peer", good, "0000000000001000", nil, connected, netcfg.Status{}, nil, "wg0 has no peer"},
		{"stale handshake", good, "0000000000001000", nil, connected, netcfg.Status{HasPeer: true, LastHandshake: time.Now().Add(-10 * time.Minute)}, nil, "no WireGuard handshake"},
		{"port bound", good, "0000000000001000", nil, withPort(&portforward.Status{Port: 40001, BoundAt: time.Now().Add(-14 * time.Minute)}), fresh, nil, ""},
		{"no port yet", good, "0000000000001000", nil, withPort(nil), fresh, nil, "no forwarded port yet"},
		{"port refused", good, "0000000000001000", nil, withPort(&portforward.Status{LastError: "getSignature: HTTP 503"}), fresh, nil, "no forwarded port yet: getSignature: HTTP 503"},
		{"port not rebound", good, "0000000000001000", nil, withPort(&portforward.Status{Port: 40001, BoundAt: time.Now().Add(-25 * time.Minute), LastError: "bindPort: timeout"}), fresh, nil, "port 40001 was last bound at"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks := useFakes(t, tt.env, tt.capEff)
			ks.problems = tt.problems
			if tt.status != nil {
				if err := writeStatus(statusFile, *tt.status); err != nil {
					t.Fatal(err)
				}
			}
			old := tunnelStatus
			t.Cleanup(func() { tunnelStatus = old })
			tunnelStatus = func() (netcfg.Status, error) { return tt.wg, tt.wgErr }
			useDNS(t, "")

			var out bytes.Buffer
			code := run([]string{"health"}, &out, &out)
			if tt.want == "" && code != 0 {
				t.Errorf("unhealthy: %s", out.String())
			}
			if tt.want != "" && (code != 1 || !strings.Contains(out.String(), tt.want)) {
				t.Errorf("exit %d, %q; want 1 and %q", code, out.String(), tt.want)
			}
		})
	}
}

// useDNS makes the DNS canary report problem ("" for none).
func useDNS(t *testing.T, problem string) {
	t.Helper()
	old := dnsProblem
	t.Cleanup(func() { dnsProblem = old })
	dnsProblem = func(context.Context) string { return problem }
}

func TestHealthNeedsDNS(t *testing.T) {
	fresh := netcfg.Status{HasPeer: true, LastHandshake: time.Now().Add(-time.Minute)}
	for _, c := range []struct {
		name   string
		status supervisor.Status
		want   string
	}{
		{"DNS fails", supervisor.Status{State: supervisor.Connected}, "DNS: DNS answers SERVFAIL"},
		// The port problem is the more useful one to show.
		{"port and DNS fail", supervisor.Status{State: supervisor.Connected, PortForwarding: true}, "no forwarded port yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			useFakes(t, map[string]string{"PIA_REGIONS": "uk"}, "0000000000001000")
			if err := writeStatus(statusFile, c.status); err != nil {
				t.Fatal(err)
			}
			old := tunnelStatus
			t.Cleanup(func() { tunnelStatus = old })
			tunnelStatus = func() (netcfg.Status, error) { return fresh, nil }
			useDNS(t, "DNS: DNS answers SERVFAIL: the DNS upstream cannot be reached through the tunnel")
			var out bytes.Buffer
			if code := run([]string{"health"}, &out, &out); code != 1 || !strings.Contains(out.String(), c.want) {
				t.Errorf("exit %d, %q; want 1 and %q", code, out.String(), c.want)
			}
		})
	}
}
