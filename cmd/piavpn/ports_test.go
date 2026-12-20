package main

import (
	"testing"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/firewall"
)

// The sockets piavpn binds are the ones the firewall keeps for it, and the
// control API is where the configuration says it is.
func TestOwnPortsAreTheFirewalls(t *testing.T) {
	if dnsAddr.Port() != firewall.DNSPort || dnsAddr.Addr().String() != "127.0.0.1" {
		t.Errorf("DNS on %s, the firewall keeps 127.0.0.1:%d", dnsAddr, firewall.DNSPort)
	}
	if controlAPIAddr.Port() != firewall.ControlAPIPort || controlAPIAddr.Port() != config.ControlAPIPort ||
		controlAPIAddr.Addr().String() != "127.0.0.1" {
		t.Errorf("control API on %s, the firewall keeps 127.0.0.1:%d, the configuration says %d",
			controlAPIAddr, firewall.ControlAPIPort, config.ControlAPIPort)
	}
}

// A socket that is missing, bound elsewhere, or of the wrong kind is
// refused: a core runs only with the sockets "piavpn run" hands it.
func TestOwnSocketsCheck(t *testing.T) {
	if err := (&ownSockets{}).check(); err == nil {
		t.Error("no sockets passed the check")
	}
	files := fakeSockets(t) // plain files, not sockets
	if err := files.check(); err == nil {
		t.Error("files that are not sockets passed the check")
	}
}
