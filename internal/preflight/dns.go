package preflight

import (
	"io/fs"
	"slices"
	"strings"
)

// forwarder is where piavpn answers DNS in the namespace.
const forwarder = "127.0.0.1"

// dockerResolver is Docker's embedded resolver on user-defined networks. It
// forwards to the container's dns: servers, which Docker lists in a comment
// ("# ExtServers: [127.0.0.1]"). Without a dns: setting it forwards to the
// host's resolver instead, and if that is on loopback ("[host(127.0.0.53)]")
// it does so from the host's network: outside the namespace, so no rule here
// sees the queries.
const dockerResolver = "127.0.0.11"

// checkDNS warns unless the namespace's resolver ends at piavpn's
// forwarder: either resolv.conf names it, or it names only Docker's resolver
// and Docker forwards only to it. The firewall sends every query to the
// forwarder anyway; the setting is what keeps Docker's resolver inside the
// namespace should the firewall be missing.
//
// It is a warning, not an error: containers sharing the namespace share this
// file and can edit it (Docker then keeps the edit across restarts), so a
// check that stopped startup would let any of them keep the tunnel down.
func checkDNS(sys System) []Problem {
	data, err := fs.ReadFile(sys.FS, "etc/resolv.conf")
	if err != nil {
		return []Problem{{Warning, "dns", "cannot read /etc/resolv.conf: " + err.Error()}}
	}
	var servers []string
	upstreams := ""
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 2 && fields[0] == "nameserver":
			servers = append(servers, fields[1])
		case strings.HasPrefix(line, "# ExtServers:"):
			upstreams = strings.TrimSpace(strings.TrimPrefix(line, "# ExtServers:"))
		}
	}
	ownForwarder := len(servers) > 0 && !slices.ContainsFunc(servers, func(s string) bool { return s != forwarder })
	viaDocker := slices.Equal(servers, []string{dockerResolver}) && upstreams == "["+forwarder+"]"
	if ownForwarder || viaDocker {
		return nil
	}
	var where string
	switch {
	case slices.Equal(servers, []string{dockerResolver}) && upstreams == "":
		where = "Docker's resolver (127.0.0.11) does not say where it forwards"
	case slices.Equal(servers, []string{dockerResolver}):
		where = "Docker's resolver (127.0.0.11) forwards to " + upstreams
	case len(servers) == 0:
		where = "/etc/resolv.conf names no server"
	default:
		where = "/etc/resolv.conf names " + strings.Join(servers, ", ")
	}
	return []Problem{{Warning, "dns", where + ", not only to piavpn's forwarder (127.0.0.1); the firewall sends every " +
		"query to the forwarder, but without it lookups could leave through the host; set dns: [127.0.0.1] on the vpn " +
		"service, and nothing else, then recreate it"}}
}
