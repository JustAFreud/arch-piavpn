package pia

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
)

// ServerListURL is PIA's signed list of regions and servers.
const ServerListURL = "https://serverlist.piaservers.net/vpninfo/servers/v6"

// maxServerList bounds the download; the real list is about 200 KB.
const maxServerList = 4 << 20

// ServerList is the part of PIA's server list piavpn uses.
type ServerList struct {
	Regions []Region `json:"regions"`
}

// Region is one PIA location, such as "uk" (London).
type Region struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DNS         string `json:"dns"` // e.g. uk-london.pvt.site; publicly certified, used as a fallback TLS name
	PortForward bool   `json:"port_forward"`
	Offline     bool   `json:"offline"`
	Servers     struct {
		WireGuard []Server `json:"wg"`
		Meta      []Server `json:"meta"` // the region's API servers (token, port forwarding)
	} `json:"servers"`
}

// Server is one PIA server: its address and the name on its certificate.
type Server struct {
	IP netip.Addr `json:"ip"`
	CN string     `json:"cn"`
}

var (
	regionIDPattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	// Certificate names look like "Server-10875-6a"; they become TLS server names.
	cnPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)
	// Region names, which have public certificates; only PIA's pvt.site
	// domain is accepted, so the fallback can never be pointed elsewhere.
	regionDNSPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.pvt\.site$`)
)

// ParseSignedServerList verifies the signature on a raw server list and
// returns its validated content. The format is the JSON document, a blank
// line, and the base64 RSA-SHA256 signature of the JSON.
func ParseSignedServerList(raw []byte, key *rsa.PublicKey) (*ServerList, error) {
	if len(raw) > maxServerList {
		return nil, fmt.Errorf("server list is %d bytes, more than the %d allowed", len(raw), maxServerList)
	}
	body, sigText, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok {
		return nil, errors.New("server list has no signature block")
	}
	sig, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(sigText)))
	if err != nil {
		return nil, fmt.Errorf("server list signature is not base64: %w", err)
	}
	digest := sha256.Sum256(body)
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return nil, errors.New("server list signature is invalid: not signed by PIA's key")
	}
	return parseServerList(body)
}

// parseServerList validates a server list whose signature has been checked.
// It is strict anyway: a bug in PIA's tooling, or a leaked key, should not
// put odd names or addresses into TLS settings or WireGuard configuration.
func parseServerList(body []byte) (*ServerList, error) {
	var list ServerList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("server list is not valid JSON: %w", err)
	}
	if len(list.Regions) == 0 {
		return nil, errors.New("server list has no regions")
	}
	for i := range list.Regions {
		r := &list.Regions[i]
		if !regionIDPattern.MatchString(r.ID) {
			return nil, fmt.Errorf("server list: invalid region id %q", truncate(r.ID))
		}
		if r.DNS != "" && !regionDNSPattern.MatchString(r.DNS) {
			return nil, fmt.Errorf("server list: region %s has an invalid name %q", r.ID, truncate(r.DNS))
		}
		for _, group := range [][]Server{r.Servers.WireGuard, r.Servers.Meta} {
			for _, s := range group {
				if !s.IP.Is4() || !s.IP.IsGlobalUnicast() || s.IP.IsPrivate() {
					return nil, fmt.Errorf("server list: region %s has an invalid server address %s", r.ID, s.IP)
				}
				if !cnPattern.MatchString(s.CN) {
					return nil, fmt.Errorf("server list: region %s has an invalid server name %q", r.ID, truncate(s.CN))
				}
			}
		}
	}
	return &list, nil
}

// Usable returns the wanted regions, in the order given, that are online,
// have WireGuard and API servers and, if portForward, support port
// forwarding. Unknown IDs are reported, so a typo does not go unnoticed.
func (l *ServerList) Usable(ids []string, portForward bool) (usable []Region, unknown []string) {
	for _, id := range ids {
		i := slices.IndexFunc(l.Regions, func(r Region) bool { return r.ID == id })
		if i < 0 {
			unknown = append(unknown, id)
			continue
		}
		r := l.Regions[i]
		if (r.PortForward || !portForward) && !r.Offline && len(r.Servers.WireGuard) > 0 && len(r.Servers.Meta) > 0 {
			usable = append(usable, r)
		}
	}
	return usable, unknown
}

// truncate shortens untrusted text before it goes into an error message.
func truncate(s string) string {
	const max = 64
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
