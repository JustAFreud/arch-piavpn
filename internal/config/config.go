package config

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
)

// ControlAPIPort is where the gluetun-compatible control API listens
// (127.0.0.1 only). arch-qbittorrent expects this port.
const ControlAPIPort = 8000

// Config is the validated configuration. Zero values are never valid; build
// it with Load.
type Config struct {
	PIA        PIA
	Network    Network
	DNS        DNS
	ControlAPI ControlAPI
	QBit       QBit
	Log        Log
}

// PIA holds the account and server choice.
type PIA struct {
	Username       Secret
	Password       Secret
	Regions        []string // in order of preference
	PortForwarding bool
}

// Network holds the inbound side: what the LAN may reach, and the tunnel MTU.
type Network struct {
	WebUIPort         uint16
	InboundPorts      []uint16       // extra TCP ports reachable from the LAN
	WebUIAllowedCIDRs []netip.Prefix // empty means any source
	WGMTU             int
}

// DNS holds the resolver choice. Upstreams is empty in pia mode, where the
// resolver comes from PIA at connect time.
type DNS struct {
	Mode      string
	Provider  string
	Upstreams []Upstream
}

// ControlAPI holds optional basic auth for the local control API.
type ControlAPI struct {
	Username string // empty means auth is off
	Password Secret
}

// QBit holds the optional direct port push to qBittorrent.
type QBit struct {
	Push   bool
	APIKey Secret
}

// Log holds logging settings.
type Log struct {
	Level  slog.Level
	Format string // "text" or "json"
}

// Source is where Load reads from. FromOS gives the real one; tests use fakes.
type Source struct {
	LookupEnv func(key string) (string, bool)
	Environ   func() []string
	FS        fs.FS // rooted at "/"; secret paths are looked up in it
}

// FromOS reads the process environment and the real filesystem.
func FromOS() Source {
	return Source{LookupEnv: os.LookupEnv, Environ: os.Environ, FS: os.DirFS("/")}
}

// FieldError is one invalid setting.
type FieldError struct {
	Key     string
	Problem string
}

func (e *FieldError) Error() string { return e.Key + ": " + e.Problem }

// Load reads and validates every setting. On failure the error lists every
// problem found (errors.Join of *FieldError), not only the first. Warnings
// (loose file modes, unknown settings) are returned in both cases, since a
// typo warning often explains an error.
func Load(src Source) (cfg *Config, warnings []string, err error) {
	l := &loader{src: src}
	cfg = &Config{}
	l.loadPIA(&cfg.PIA)
	l.loadNetwork(&cfg.Network)
	l.loadDNS(&cfg.DNS)
	l.loadControlAPI(&cfg.ControlAPI)
	l.loadQBit(&cfg.QBit, cfg.PIA.PortForwarding)
	l.loadLog(&cfg.Log)
	l.checkUnknown()
	if len(l.errs) > 0 {
		return nil, l.warnings, errors.Join(l.errs...)
	}
	return cfg, l.warnings, nil
}

// loader collects errors so every problem is reported in one run.
type loader struct {
	src      Source
	errs     []error
	warnings []string
}

func (l *loader) fail(key, format string, args ...any) {
	l.errs = append(l.errs, &FieldError{Key: key, Problem: fmt.Sprintf(format, args...)})
}

// get returns the trimmed value of key, or def when unset or blank.
func (l *loader) get(key, def string) string {
	if v, ok := l.src.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

// parse runs fn on the value of key (or def) and records any error.
func parse[T any](l *loader, key, def string, fn func(string) (T, error)) T {
	v, err := fn(l.get(key, def))
	if err != nil {
		l.fail(key, "%v", err)
	}
	return v
}

// secret reads the file named by KEY_FILE (or def). Credentials are never
// taken from the environment, where "docker inspect" would show them.
func (l *loader) secret(key, def string) Secret {
	fileKey := key + "_FILE"
	if _, ok := l.src.LookupEnv(key); ok {
		// Never echo the value.
		l.fail(key, "credentials must not be set in the environment; put the value in a file and use Compose secrets (%s)", fileKey)
		return Secret{}
	}
	v, warning, err := readSecret(l.src.FS, l.get(fileKey, def))
	if err != nil {
		l.fail(fileKey, "%v", err)
		return Secret{}
	}
	if warning != "" {
		l.warnings = append(l.warnings, warning)
	}
	return NewSecret(v)
}

func (l *loader) loadPIA(p *PIA) {
	p.Username = l.secret("PIA_USERNAME", "/run/secrets/pia_username")
	p.Password = l.secret("PIA_PASSWORD", "/run/secrets/pia_password")
	if u := p.Username.Value(); u != "" && strings.ContainsAny(u, " \t") {
		l.fail("PIA_USERNAME_FILE", "the username contains spaces; PIA usernames look like p1234567")
	}
	p.Regions = parse(l, "PIA_REGIONS", "", parseRegions)
	p.PortForwarding = parse(l, "PORT_FORWARDING", "true", parseBool)
}

func (l *loader) loadNetwork(n *Network) {
	n.WebUIPort = parse(l, "WEBUI_PORT", "8080", parsePort)
	n.InboundPorts = parse(l, "INBOUND_PORTS", "", parsePortList)
	n.WebUIAllowedCIDRs = parse(l, "WEBUI_ALLOWED_CIDRS", "", parseCIDRList)
	n.WGMTU = parse(l, "WG_MTU", "1420", parseMTU)
	for _, p := range n.InboundPorts {
		if p == n.WebUIPort {
			l.fail("INBOUND_PORTS", "port %d is already the WebUI port; list only extra ports", p)
		}
	}
}

func (l *loader) loadDNS(d *DNS) {
	d.Mode = parse(l, "DNS_MODE", DNSModeDoH, func(s string) (string, error) {
		return oneOf(s, DNSModeDoH, DNSModePlain, DNSModePIA)
	})
	names := []string{"custom"}
	for name := range builtinProviders {
		names = append(names, name)
	}
	sort.Strings(names)
	d.Provider = parse(l, "DNS_PROVIDER", "quad9", func(s string) (string, error) { return oneOf(s, names...) })

	switch {
	case d.Mode == DNSModePIA:
		// PIA's resolver address arrives with each connection.
	case d.Provider == "custom":
		d.Upstreams = parse(l, "DNS_UPSTREAMS", "", func(s string) ([]Upstream, error) { return parseUpstreams(s, d.Mode) })
	case d.Provider != "":
		d.Upstreams = builtinProviders[d.Provider]
	}
	if d.Provider != "custom" && l.get("DNS_UPSTREAMS", "") != "" {
		l.fail("DNS_UPSTREAMS", "only used with DNS_PROVIDER=custom; remove it or set DNS_PROVIDER=custom")
	}
}

// arch-qbittorrent passes the control API credentials unquoted, so only
// letters and digits are safe.
var (
	apiUsername = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	apiPassword = regexp.MustCompile(`^[A-Za-z0-9]{12,128}$`)
)

func (l *loader) loadControlAPI(c *ControlAPI) {
	c.Username = l.get("CONTROL_API_USERNAME", "")
	if c.Username == "" {
		return
	}
	if !apiUsername.MatchString(c.Username) {
		l.fail("CONTROL_API_USERNAME", "use letters and digits only")
	}
	c.Password = l.secret("CONTROL_API_PASSWORD", "/run/secrets/control_api_password")
	if c.Password.IsSet() && !apiPassword.MatchString(c.Password.Value()) {
		l.fail("CONTROL_API_PASSWORD_FILE", "the password must be 12-128 letters and digits (qBittorrent's client passes it unquoted)")
	}
}

// qbtAPIKey is the shape of qBittorrent's API keys ("qbt_" and 28 letters
// and digits in 5.3), loosely, so a mistaken copy is caught at startup.
var qbtAPIKey = regexp.MustCompile(`^qbt_[A-Za-z0-9]{8,124}$`)

func (l *loader) loadQBit(q *QBit, portForwarding bool) {
	q.Push = parse(l, "QBT_PUSH", "false", parseBool)
	if !q.Push {
		return
	}
	if !portForwarding {
		l.fail("QBT_PUSH", "pushes the forwarded port, so it needs PORT_FORWARDING=true")
	}
	q.APIKey = l.secret("QBT_API_KEY", "/run/secrets/qbt_api_key")
	if q.APIKey.IsSet() && !qbtAPIKey.MatchString(q.APIKey.Value()) {
		l.fail("QBT_API_KEY_FILE", "not a qBittorrent API key (they start with qbt_, then letters and digits); copy it again from qBittorrent's WebUI (Options, WebUI, API key)")
	}
}

func (l *loader) loadLog(g *Log) {
	g.Level = parse(l, "LOG_LEVEL", "info", parseLogLevel)
	g.Format = parse(l, "LOG_FORMAT", "text", func(s string) (string, error) { return oneOf(s, "text", "json") })
}

// knownKeys are every variable Load reads. Anything else with one of our
// prefixes is most likely a typo (e.g. PIA_REGION), which would otherwise be
// silently ignored.
var knownKeys = map[string]bool{
	"PIA_USERNAME_FILE": true, "PIA_PASSWORD_FILE": true, "PIA_REGIONS": true, "PORT_FORWARDING": true,
	"WEBUI_PORT": true, "INBOUND_PORTS": true, "WEBUI_ALLOWED_CIDRS": true, "WG_MTU": true,
	"DNS_MODE": true, "DNS_PROVIDER": true, "DNS_UPSTREAMS": true,
	"CONTROL_API_USERNAME": true, "CONTROL_API_PASSWORD_FILE": true,
	"QBT_PUSH": true, "QBT_API_KEY_FILE": true,
	"LOG_LEVEL": true, "LOG_FORMAT": true,
}

var ourPrefixes = []string{"PIA_", "PORT_", "WEBUI_", "INBOUND_", "WG_", "DNS_", "CONTROL_API_", "QBT_", "LOG_"}

func (l *loader) checkUnknown() {
	if l.src.Environ == nil {
		return
	}
	for _, kv := range l.src.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if knownKeys[key] || key == "PIA_USERNAME" || key == "PIA_PASSWORD" ||
			key == "CONTROL_API_PASSWORD" || key == "QBT_API_KEY" {
			continue // the credential keys get their own error in secret()
		}
		for _, prefix := range ourPrefixes {
			if strings.HasPrefix(key, prefix) {
				l.warnings = append(l.warnings, fmt.Sprintf("unknown setting %s is ignored; check the spelling against the configuration reference", key))
				break
			}
		}
	}
}
