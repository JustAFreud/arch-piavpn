// Package preflight checks that the container was started the way piavpn
// needs: the right capability, the sysctls from compose.yaml, the host's
// WireGuard module, a Docker network that cannot collide with PIA's
// addresses, DNS that ends at piavpn's forwarder and enough CPU to close the
// network in time. Every problem says how to fix it.
//
// It only reads /proc, /sys and the interface list; it changes nothing.
package preflight

import (
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Severity says whether a problem stops startup.
type Severity int

// Severities, in increasing order.
const (
	Warning Severity = iota // reported, startup continues
	Error                   // startup cannot continue safely
)

func (s Severity) String() string {
	if s == Error {
		return "error"
	}
	return "warning"
}

// Problem is one failed check.
type Problem struct {
	Severity Severity
	Check    string // short name, e.g. "capabilities"
	Message  string // what is wrong and how to fix it
}

func (p Problem) String() string { return fmt.Sprintf("%s: %s: %s", p.Severity, p.Check, p.Message) }

// System is what the checks read. Real returns the live system.
type System struct {
	FS         fs.FS // rooted at "/"
	Interfaces func() ([]Interface, error)
}

// Interface is a network interface and its addresses.
type Interface struct {
	Name     string
	Prefixes []netip.Prefix
}

// Real returns the running system.
func Real() System {
	return System{FS: os.DirFS("/"), Interfaces: liveInterfaces}
}

// Run performs every check and returns all problems found.
func Run(sys System) []Problem {
	var out []Problem
	for _, check := range []func(System) []Problem{
		checkCapabilities, checkSysctls, checkWireGuard, checkSubnet, checkDNS, checkCPU,
	} {
		out = append(out, check(sys)...)
	}
	return out
}

// HasErrors reports whether any problem stops startup.
func HasErrors(problems []Problem) bool {
	for _, p := range problems {
		if p.Severity == Error {
			return true
		}
	}
	return false
}

// Linux capability bit numbers (include/uapi/linux/capability.h).
const capNetAdmin = 12

func checkCapabilities(sys System) []Problem {
	status, err := fs.ReadFile(sys.FS, "proc/self/status")
	if err != nil {
		return []Problem{{Error, "capabilities", "cannot read /proc/self/status: " + err.Error()}}
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(status), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			fields[k] = strings.TrimSpace(v)
		}
	}
	effective, err := strconv.ParseUint(fields["CapEff"], 16, 64)
	if err != nil {
		return []Problem{{Error, "capabilities", "cannot parse CapEff in /proc/self/status"}}
	}

	var out []Problem
	const want = uint64(1) << capNetAdmin
	if effective&want == 0 {
		out = append(out, Problem{Error, "capabilities",
			"NET_ADMIN is missing; the vpn service needs cap_add: [NET_ADMIN] to set up the firewall and tunnel"})
	}
	if extra := effective &^ want; extra != 0 {
		out = append(out, Problem{Warning, "capabilities", fmt.Sprintf(
			"the container has more privileges than it needs (CapEff %016x); use cap_drop: [ALL] and cap_add: [NET_ADMIN], and do not use privileged: true", effective)})
	}
	if fields["NoNewPrivs"] != "1" {
		out = append(out, Problem{Warning, "no-new-privileges",
			"no-new-privileges is off; add security_opt: [no-new-privileges:true] to the vpn service"})
	}
	return out
}

// requiredSysctls are set in compose.yaml. Network sysctls are per network
// namespace, so only the container's own settings matter.
var requiredSysctls = []struct {
	path, want, why string
}{
	{"net/ipv4/conf/all/src_valid_mark", "1", "routing by firewall mark needs it"},
	{"net/ipv4/conf/all/rp_filter", "2", "strict reverse-path filtering drops tunnel replies"},
	{"net/ipv4/tcp_fwmark_accept", "1", "WebUI replies must keep their connection mark"},
}

func checkSysctls(sys System) []Problem {
	var out []Problem
	for _, s := range requiredSysctls {
		got, err := fs.ReadFile(sys.FS, "proc/sys/"+s.path)
		key := strings.ReplaceAll(s.path, "/", ".")
		if err != nil || strings.TrimSpace(string(got)) != s.want {
			out = append(out, Problem{Error, "sysctls", fmt.Sprintf(
				"%s must be %s (%s); add it under sysctls in compose.yaml", key, s.want, s.why)})
		}
	}
	// No IPv6 at all is fine too (the host may have it disabled).
	if got, err := fs.ReadFile(sys.FS, "proc/sys/net/ipv6/conf/all/disable_ipv6"); err == nil && strings.TrimSpace(string(got)) != "1" {
		out = append(out, Problem{Error, "sysctls",
			"IPv6 must be disabled in the container (the tunnel is IPv4 only); add net.ipv6.conf.all.disable_ipv6=1 and net.ipv6.conf.default.disable_ipv6=1 under sysctls in compose.yaml"})
	}
	return out
}

// checkWireGuard looks for the module in /sys. A kernel with WireGuard built
// in may not list it there, so this is only a warning; creating the tunnel
// interface later is the definitive test.
func checkWireGuard(sys System) []Problem {
	if _, err := fs.Stat(sys.FS, "sys/module/wireguard"); err == nil {
		return nil
	}
	return []Problem{{Warning, "wireguard",
		"the WireGuard kernel module does not appear to be loaded on the host; on the host run 'sudo modprobe wireguard' " +
			"and add 'wireguard' to /etc/modules-load.d/wireguard.conf (Linux 5.6 or newer is required)"}}
}

// pia10 is PIA's in-tunnel range: tunnel addresses, gateways and DNS.
var pia10 = netip.MustParsePrefix("10.0.0.0/8")

// checkSubnet makes sure the Docker network (eth0) does not overlap PIA's
// addresses; overlapping routes would send tunnel traffic to the LAN side.
func checkSubnet(sys System) []Problem {
	ifaces, err := sys.Interfaces()
	if err != nil {
		return []Problem{{Error, "subnet", "cannot list network interfaces: " + err.Error()}}
	}
	for _, iface := range ifaces {
		if iface.Name != "eth0" {
			continue
		}
		for _, p := range iface.Prefixes {
			if p.Addr().Is4() && p.Overlaps(pia10) {
				return []Problem{{Error, "subnet", fmt.Sprintf(
					"the container network %s overlaps PIA's 10.0.0.0/8; set VPN_SUBNET in .env to a range outside it (default 172.29.0.0/24) and run 'docker compose up -d'", p.Masked())}}
			}
		}
		return nil
	}
	return []Problem{{Error, "subnet", "no eth0 interface; the vpn service must use the bridge network from compose.yaml, not network_mode: host"}}
}

func liveInterfaces() ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Interface
	for _, nif := range ifs {
		addrs, err := nif.Addrs()
		if err != nil {
			return nil, fmt.Errorf("addresses of %s: %w", nif.Name, err)
		}
		iface := Interface{Name: nif.Name}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				iface.Prefixes = append(iface.Prefixes, p)
			}
		}
		out = append(out, iface)
	}
	return out, nil
}
