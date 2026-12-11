package config

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
)

// testSource builds a Source from a map of variables and secret files.
// File paths are absolute in env values and relative ("run/...") in files.
func testSource(env map[string]string, files fstest.MapFS) Source {
	return Source{
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		Environ: func() []string {
			var out []string
			for k, v := range env {
				out = append(out, k+"="+v)
			}
			return out
		},
		FS: files,
	}
}

func secretFile(v string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(v), Mode: 0o400}
}

// validFiles holds the secrets a minimal valid setup needs.
func validFiles() fstest.MapFS {
	return fstest.MapFS{
		"run/secrets/pia_username": secretFile("p1234567\n"),
		"run/secrets/pia_password": secretFile("correct horse battery\n"),
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, warnings, err := Load(testSource(map[string]string{"PIA_REGIONS": "de-frankfurt"}, validFiles()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.PIA.Username.Value(); got != "p1234567" {
		t.Errorf("username = %q, want trailing newline trimmed", got)
	}
	if got := cfg.PIA.Password.Value(); got != "correct horse battery" {
		t.Errorf("password = %q, want inner spaces kept", got)
	}
	checks := []struct {
		name string
		ok   bool
	}{
		{"port forwarding on", cfg.PIA.PortForwarding},
		{"WebUI port 8080", cfg.Network.WebUIPort == 8080},
		{"MTU 1420", cfg.Network.WGMTU == 1420},
		{"DoH mode", cfg.DNS.Mode == DNSModeDoH},
		{"Quad9 provider", cfg.DNS.Provider == "quad9" && len(cfg.DNS.Upstreams) == 2},
		{"API auth off", cfg.ControlAPI.Username == ""},
		{"push off", !cfg.QBit.Push},
		{"log info/text", cfg.Log.Level == slog.LevelInfo && cfg.Log.Format == "text"},
		{"no warnings", len(warnings) == 0},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("default: %s: not as expected", c.name)
		}
	}
}

func TestLoadValidSettings(t *testing.T) {
	files := validFiles()
	files["run/secrets/control_api_password"] = secretFile("abcDEF123456")
	files["run/secrets/qbt_api_key"] = secretFile("qbt_abc12345")
	env := map[string]string{
		"PIA_REGIONS":          " DE-Frankfurt, nl_amsterdam ,",
		"PORT_FORWARDING":      " On ",
		"WEBUI_PORT":           "8090",
		"INBOUND_PORTS":        "6881, 6881,9000",
		"WEBUI_ALLOWED_CIDRS":  "192.168.1.7/24, 10.0.0.5",
		"WG_MTU":               "1380",
		"DNS_PROVIDER":         "custom",
		"DNS_UPSTREAMS":        "https://9.9.9.9/dns-query#dns.quad9.net",
		"CONTROL_API_USERNAME": "qbt",
		"QBT_PUSH":             "true",
		"LOG_LEVEL":            "DEBUG",
		"LOG_FORMAT":           "json",
	}
	cfg, _, err := Load(testSource(env, files))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := strings.Join(cfg.PIA.Regions, ","); got != "de-frankfurt,nl_amsterdam" {
		t.Errorf("regions = %q", got)
	}
	if !cfg.PIA.PortForwarding {
		t.Error("PORT_FORWARDING=' On ' not honoured")
	}
	if len(cfg.Network.InboundPorts) != 2 {
		t.Errorf("inbound ports = %v, want duplicates removed", cfg.Network.InboundPorts)
	}
	wantCIDRs := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.0.0.5/32")}
	for i, p := range wantCIDRs {
		if cfg.Network.WebUIAllowedCIDRs[i] != p {
			t.Errorf("CIDR %d = %v, want %v", i, cfg.Network.WebUIAllowedCIDRs[i], p)
		}
	}
	if u := cfg.DNS.Upstreams[0]; u.URL() != "https://9.9.9.9/dns-query" || u.TLSName != "dns.quad9.net" {
		t.Errorf("upstream = %+v", u)
	}
	if cfg.ControlAPI.Password.Value() != "abcDEF123456" || cfg.QBit.APIKey.Value() != "qbt_abc12345" {
		t.Error("optional secrets not read")
	}
}

// Each case changes the minimal valid setup and expects an error naming key
// and containing want, so users are told what to fix.
func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name  string
		env   map[string]string
		files map[string]*fstest.MapFile // added to (or, if nil value, removed from) the valid files
		key   string
		want  string
	}{
		{"regions missing", map[string]string{"PIA_REGIONS": " "}, nil, "PIA_REGIONS", "required"},
		{"region bad chars", map[string]string{"PIA_REGIONS": "de frankfurt"}, nil, "PIA_REGIONS", "not a region id"},
		{"region twice", map[string]string{"PIA_REGIONS": "uk,UK"}, nil, "PIA_REGIONS", "listed twice"},
		{"bad bool", map[string]string{"PORT_FORWARDING": "maybe"}, nil, "PORT_FORWARDING", "true or false"},
		{"port zero", map[string]string{"WEBUI_PORT": "0"}, nil, "WEBUI_PORT", "not a port"},
		{"port too big", map[string]string{"WEBUI_PORT": "70000"}, nil, "WEBUI_PORT", "not a port"},
		{"port reserved", map[string]string{"WEBUI_PORT": "8000"}, nil, "WEBUI_PORT", "control API"},
		{"inbound dup of webui", map[string]string{"INBOUND_PORTS": "8080"}, nil, "INBOUND_PORTS", "already the WebUI port"},
		{"cidr ipv6", map[string]string{"WEBUI_ALLOWED_CIDRS": "fd00::/8"}, nil, "WEBUI_ALLOWED_CIDRS", "IPv4"},
		{"mtu low", map[string]string{"WG_MTU": "576"}, nil, "WG_MTU", "1280 to 1500"},
		{"dns mode", map[string]string{"DNS_MODE": "dot"}, nil, "DNS_MODE", "one of"},
		{"dns provider", map[string]string{"DNS_PROVIDER": "google"}, nil, "DNS_PROVIDER", "one of"},
		{"custom without upstreams", map[string]string{"DNS_PROVIDER": "custom"}, nil, "DNS_UPSTREAMS", "required"},
		{"upstream by name", map[string]string{"DNS_PROVIDER": "custom", "DNS_UPSTREAMS": "https://dns.quad9.net/dns-query#dns.quad9.net"}, nil, "DNS_UPSTREAMS", "IPv4 address"},
		{"upstream no tls name", map[string]string{"DNS_PROVIDER": "custom", "DNS_UPSTREAMS": "https://9.9.9.9/dns-query"}, nil, "DNS_UPSTREAMS", "TLS name"},
		{"upstream http", map[string]string{"DNS_PROVIDER": "custom", "DNS_UPSTREAMS": "http://9.9.9.9/dns-query#a.b"}, nil, "DNS_UPSTREAMS", "expected https"},
		{"upstreams without custom", map[string]string{"DNS_UPSTREAMS": "9.9.9.9"}, nil, "DNS_UPSTREAMS", "only used with"},
		{"log level", map[string]string{"LOG_LEVEL": "loud"}, nil, "LOG_LEVEL", "debug, info"},
		{"password in env", map[string]string{"PIA_PASSWORD": "hunter2"}, nil, "PIA_PASSWORD", "must not be set in the environment"},
		{"secret missing", nil, map[string]*fstest.MapFile{"run/secrets/pia_password": nil}, "PIA_PASSWORD_FILE", "not found"},
		{"secret empty", nil, map[string]*fstest.MapFile{"run/secrets/pia_password": secretFile("\n")}, "PIA_PASSWORD_FILE", "empty"},
		{"secret two lines", nil, map[string]*fstest.MapFile{"run/secrets/pia_password": secretFile("a\nb")}, "PIA_PASSWORD_FILE", "one line"},
		{"secret huge", nil, map[string]*fstest.MapFile{"run/secrets/pia_password": secretFile(strings.Repeat("a", maxSecretSize+1))}, "PIA_PASSWORD_FILE", "larger than"},
		{"secret relative path", map[string]string{"PIA_PASSWORD_FILE": "pw.txt"}, nil, "PIA_PASSWORD_FILE", "absolute"},
		{"username spaces", nil, map[string]*fstest.MapFile{"run/secrets/pia_username": secretFile("p123 4567")}, "PIA_USERNAME_FILE", "spaces"},
		{"api user symbols", map[string]string{"CONTROL_API_USERNAME": "a b"}, map[string]*fstest.MapFile{"run/secrets/control_api_password": secretFile("abcDEF123456")}, "CONTROL_API_USERNAME", "letters and digits"},
		{"api password short", map[string]string{"CONTROL_API_USERNAME": "qbt"}, map[string]*fstest.MapFile{"run/secrets/control_api_password": secretFile("short")}, "CONTROL_API_PASSWORD_FILE", "12-128"},
		{"api password symbols", map[string]string{"CONTROL_API_USERNAME": "qbt"}, map[string]*fstest.MapFile{"run/secrets/control_api_password": secretFile("abc$DEF123456")}, "CONTROL_API_PASSWORD_FILE", "12-128"},
		{"push without key", map[string]string{"QBT_PUSH": "yes"}, nil, "QBT_API_KEY_FILE", "not found"},
		{"bool", map[string]string{"PORT_FORWARDING": "nope"}, nil, "PORT_FORWARDING", "true or false"},
		{"push without port forwarding", map[string]string{"QBT_PUSH": "yes", "PORT_FORWARDING": "no"}, map[string]*fstest.MapFile{"run/secrets/qbt_api_key": secretFile("qbt_abc12345")}, "QBT_PUSH", "PORT_FORWARDING=true"},
		{"push key without prefix", map[string]string{"QBT_PUSH": "yes"}, map[string]*fstest.MapFile{"run/secrets/qbt_api_key": secretFile("abc12345abc12345")}, "QBT_API_KEY_FILE", "start with qbt_"},
		{"push key with quotes", map[string]string{"QBT_PUSH": "yes"}, map[string]*fstest.MapFile{"run/secrets/qbt_api_key": secretFile(`"qbt_abc12345"`)}, "QBT_API_KEY_FILE", "start with qbt_"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := map[string]string{"PIA_REGIONS": "de-frankfurt"}
			for k, v := range tt.env {
				env[k] = v
			}
			files := validFiles()
			for k, v := range tt.files {
				if v == nil {
					delete(files, k)
				} else {
					files[k] = v
				}
			}
			_, _, err := Load(testSource(env, files))
			assertFieldError(t, err, tt.key, tt.want)
			if err != nil && strings.Contains(err.Error(), "hunter2") {
				t.Error("error message contains the secret value")
			}
		})
	}
}

func assertFieldError(t *testing.T, err error, key, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("Load succeeded, want error for %s", key)
	}
	var fe *FieldError
	for _, e := range unjoin(err) {
		if errors.As(e, &fe) && fe.Key == key && strings.Contains(fe.Problem, want) {
			return
		}
	}
	t.Errorf("error %q: want a %s error containing %q", err, key, want)
}

func unjoin(err error) []error {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return j.Unwrap()
	}
	return []error{err}
}

func TestLoadReportsEveryProblem(t *testing.T) {
	env := map[string]string{"WEBUI_PORT": "x", "WG_MTU": "x", "LOG_LEVEL": "x"}
	_, _, err := Load(testSource(env, fstest.MapFS{}))
	// PIA_REGIONS, two secret files, and the three bad values above.
	if n := len(unjoin(err)); n != 6 {
		t.Errorf("got %d problems, want 6: %v", n, err)
	}
}

func TestLoadWarnings(t *testing.T) {
	files := validFiles()
	files["run/secrets/pia_password"] = &fstest.MapFile{Data: []byte("pw"), Mode: 0o644}
	env := map[string]string{"PIA_REGIONS": "uk", "PIA_REGION": "uk", "HOME": "/root"}
	_, warnings, err := Load(testSource(env, files))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	all := strings.Join(warnings, "\n")
	if !strings.Contains(all, "readable by other users") {
		t.Errorf("no warning for mode 0644: %q", all)
	}
	if !strings.Contains(all, "unknown setting PIA_REGION ") {
		t.Errorf("no warning for misspelt PIA_REGION: %q", all)
	}
	if strings.Contains(all, "HOME") {
		t.Errorf("warned about an unrelated variable: %q", all)
	}
}

// permFS fails every Open with a permission error, like a host file owned by
// another user when the container has no CAP_DAC_OVERRIDE.
type permFS struct{}

func (permFS) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
}

func TestSecretPermissionDeniedExplainsFix(t *testing.T) {
	src := testSource(map[string]string{"PIA_REGIONS": "uk"}, nil)
	src.FS = permFS{}
	_, _, err := Load(src)
	assertFieldError(t, err, "PIA_PASSWORD_FILE", "make secrets")
}

// A typo warning must survive alongside errors: it often explains them.
func TestLoadWarnsEvenWhenInvalid(t *testing.T) {
	env := map[string]string{"PIA_REGION": "uk"} // PIA_REGIONS misspelt, so also missing
	_, warnings, err := Load(testSource(env, validFiles()))
	assertFieldError(t, err, "PIA_REGIONS", "required")
	if !strings.Contains(strings.Join(warnings, "\n"), "unknown setting PIA_REGION ") {
		t.Errorf("typo warning missing: %q", warnings)
	}
}
