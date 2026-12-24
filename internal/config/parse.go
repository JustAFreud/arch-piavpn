package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Parsers for single values. Each returns an error that says what was
// expected; Load adds the variable name in front.

// splitList splits a comma-separated value, trimming spaces and skipping
// empty items, so "a, b," and "a,b" mean the same.
func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func parseBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "yes", "on", "1":
		return true, nil
	case "false", "no", "off", "0":
		return false, nil
	}
	return false, errors.New("must be true or false")
}

// parsePort accepts 1-65535. Ports reserved inside the namespace are refused.
func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%q is not a port number (1-65535)", s)
	}
	if reason, ok := reservedPorts[uint16(n)]; ok {
		return 0, fmt.Errorf("port %d is used by %s inside the container; choose another", n, reason)
	}
	return uint16(n), nil
}

// reservedPorts are taken inside the shared network namespace.
var reservedPorts = map[uint16]string{
	53:             "the DNS forwarder",
	ControlAPIPort: "the control API",
}

const maxListItems = 32

func parsePortList(s string) ([]uint16, error) {
	items := splitList(s)
	if len(items) > maxListItems {
		return nil, fmt.Errorf("at most %d ports are allowed", maxListItems)
	}
	seen := map[uint16]bool{}
	var ports []uint16
	for _, item := range items {
		p, err := parsePort(item)
		if err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	return ports, nil
}

// parseBind accepts the host address the WebUI is published on. It must be
// IPv4: the vpn network has no IPv6, so Docker passes on a connection made
// over IPv6 as if it came from the network's own gateway. That is a private
// address, and WEBUI_ALLOWED_CIDRS would let every client in.
func parseBind(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address of the host: over IPv6, WEBUI_ALLOWED_CIDRS cannot tell who connects", s)
	}
	return a, nil
}

// homeNetworks is the default WEBUI_ALLOWED_CIDRS: the private ranges of home
// and Docker networks, and the shared range that home VPNs such as Tailscale
// use. No address on the internet is in them.
const homeNetworks = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10"

// parseCIDRList accepts IPv4 networks such as 192.168.1.0/24. A bare address
// means that single host. IPv6 is refused because the container disables it.
// A network inside another one listed is left out: it adds nothing, and nft
// refuses overlapping networks. A list that names none, such as ",", is
// refused: it would let nobody in.
func parseCIDRList(s string) ([]netip.Prefix, error) {
	items := splitList(s)
	if len(items) == 0 {
		return nil, errors.New("names no network: leave it empty for the private networks, or list some, e.g. 192.168.1.0/24")
	}
	if len(items) > maxListItems {
		return nil, fmt.Errorf("at most %d networks are allowed", maxListItems)
	}
	var out []netip.Prefix
	for _, item := range items {
		var p netip.Prefix
		var err error
		if strings.Contains(item, "/") {
			p, err = netip.ParsePrefix(item)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(item); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("%q is not an IPv4 network like 192.168.1.0/24", item)
		}
		out = append(out, p.Masked())
	}
	return withoutContained(out), nil
}

// withoutContained drops each network that another one contains, and all but
// one of equal ones.
func withoutContained(nets []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for i, p := range nets {
		redundant := false
		for j, q := range nets {
			if i != j && q.Overlaps(p) && (q.Bits() < p.Bits() || (q == p && j < i)) {
				redundant = true
			}
		}
		if !redundant {
			out = append(out, p)
		}
	}
	return out
}

// regionID matches PIA region ids such as "de-frankfurt" or "ca_toronto".
var regionID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

const maxRegions = 16

func parseRegions(s string) ([]string, error) {
	items := splitList(strings.ToLower(s))
	if len(items) == 0 {
		return nil, errors.New("required: set one or more region ids in order of preference, " +
			"e.g. PIA_REGIONS=de-frankfurt,nl_amsterdam")
	}
	if len(items) > maxRegions {
		return nil, fmt.Errorf("at most %d regions are allowed", maxRegions)
	}
	seen := map[string]bool{}
	for _, id := range items {
		if !regionID.MatchString(id) {
			return nil, fmt.Errorf("%q is not a region id (lowercase letters, digits, '-' and '_')", id)
		}
		if seen[id] {
			return nil, fmt.Errorf("%q is listed twice", id)
		}
		seen[id] = true
	}
	return items, nil
}

func parseMTU(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < minMTU || n > maxMTU {
		return 0, fmt.Errorf("%q must be a number from %d to %d", s, minMTU, maxMTU)
	}
	return n, nil
}

const (
	minMTU = 1280
	maxMTU = 1500
)

func parseLogLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, errors.New("must be debug, info, warn or error")
}

// oneOf returns s (lowercased) if it is one of the allowed values.
func oneOf(s string, allowed ...string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	for _, a := range allowed {
		if v == a {
			return v, nil
		}
	}
	return "", fmt.Errorf("must be one of: %s", strings.Join(allowed, ", "))
}
