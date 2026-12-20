package firewall

import (
	_ "embed"
	"fmt"
	"net/netip"
	"strings"
	"text/template"
)

// Socket marks used by piavpn. See piavpn.nft.tmpl for what each allows.
const (
	MarkWireGuard = 0xca6c
	MarkBootstrap = 0x5150
	MarkDNS       = 0x5153
	MarkListener  = 0x5154 // piavpn's own listening sockets on 127.0.0.1
	MarkWebUI     = 0x1
)

// OwnPorts are the ports piavpn serves on 127.0.0.1 with sockets carrying
// MarkListener: DNS (UDP and TCP) and the control API (TCP,
// config.ControlAPIPort). The input chain gives loopback traffic for them
// only to such sockets.
const (
	DNSPort        = 53
	ControlAPIPort = 8000
)

// Spec is everything the ruleset depends on. The zero Spec is the fully
// closed ruleset installed at startup, before the configuration is read.
type Spec struct {
	InboundPorts  []uint16       // TCP ports the LAN may reach (WebUI first)
	WebUISources  []netip.Prefix // empty: any source
	WGEndpoint    netip.AddrPort // invalid: no tunnel yet
	BootstrapIPs  []netip.Addr   // PIA and DoH addresses for bootstrap calls
	ForwardedPort uint16         // 0: none
}

//go:embed piavpn.nft.tmpl
var templateText string

var rulesetTemplate = template.Must(template.New("piavpn.nft").Funcs(template.FuncMap{
	"join": join,
}).Parse(templateText))

// join renders a list as nft set elements: "a, b, c".
func join(items any) string {
	var parts []string
	switch v := items.(type) {
	case []uint16:
		for _, p := range v {
			parts = append(parts, fmt.Sprint(p))
		}
	case []netip.Addr:
		for _, a := range v {
			parts = append(parts, a.String())
		}
	case []netip.Prefix:
		for _, p := range v {
			parts = append(parts, p.String())
		}
	default:
		panic(fmt.Sprintf("join: unsupported type %T", items))
	}
	return strings.Join(parts, ", ")
}

// Render returns the nft script for spec. It refuses anything that is not
// IPv4 or not a valid port, since the result is executed as nft commands.
func Render(spec Spec) (string, error) {
	if err := spec.validate(); err != nil {
		return "", fmt.Errorf("firewall spec: %w", err)
	}
	var b strings.Builder
	if err := rulesetTemplate.Execute(&b, spec); err != nil {
		return "", fmt.Errorf("rendering firewall template: %w", err)
	}
	return b.String(), nil
}

func (s Spec) validate() error {
	for _, p := range s.InboundPorts {
		if p == 0 {
			return fmt.Errorf("inbound port 0")
		}
	}
	for _, p := range s.WebUISources {
		if !p.IsValid() || !p.Addr().Is4() {
			return fmt.Errorf("WebUI source %v is not an IPv4 network", p)
		}
	}
	if s.WGEndpoint.IsValid() && (!s.WGEndpoint.Addr().Is4() || s.WGEndpoint.Port() == 0) {
		return fmt.Errorf("WireGuard endpoint %v is not IPv4 address:port", s.WGEndpoint)
	}
	for _, a := range s.BootstrapIPs {
		if !a.Is4() {
			return fmt.Errorf("bootstrap address %v is not IPv4", a)
		}
	}
	return nil
}
