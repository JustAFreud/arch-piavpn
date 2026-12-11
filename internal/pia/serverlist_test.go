package pia

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/assets"
)

// realList is a server list captured from PIA, signed with PIA's real key.
const realList = "testdata/serverlist-v6-20261209.raw"

func pinnedKey(t testing.TB) *rsa.PublicKey {
	t.Helper()
	k, err := assets.RegionsKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// testKey is a throwaway key for lists with chosen content; generated once.
var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func sign(t testing.TB, body string) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte(body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, testKey(), crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(body + "\n\n" + base64.StdEncoding.EncodeToString(sig) + "\n")
}

func TestRealListVerifiesWithThePinnedKey(t *testing.T) {
	raw, err := os.ReadFile(realList)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseSignedServerList(raw, pinnedKey(t))
	if err != nil {
		t.Fatal(err)
	}
	usable, unknown := list.Usable([]string{"uk", "nosuchregion", "uk_manchester"}, true)
	if len(usable) != 2 || usable[0].ID != "uk" || usable[1].ID != "uk_manchester" {
		t.Errorf("usable = %v, want uk then uk_manchester", ids(usable))
	}
	if len(unknown) != 1 || unknown[0] != "nosuchregion" {
		t.Errorf("unknown = %v", unknown)
	}
	wg := usable[0].Servers.WireGuard[0]
	if !wg.IP.Is4() || wg.CN == "" {
		t.Errorf("first WireGuard server: %+v", wg)
	}
}

// Any change to a signed list, or a list signed by another key, is rejected.
func TestTamperedListsAreRejected(t *testing.T) {
	raw, err := os.ReadFile(realList)
	if err != nil {
		t.Fatal(err)
	}
	body, sig, _ := bytes.Cut(raw, []byte("\n\n"))
	tests := map[string][]byte{
		"one byte changed":        bytes.Replace(raw, []byte(`"uk"`), []byte(`"uK"`), 1),
		"address swapped":         bytes.Replace(raw, []byte(`"ip":"`), []byte(`"ip":"6`), 1),
		"signature from test key": sign(t, string(body)),
		"no signature":            body,
		"signature not base64":    append(append(append([]byte{}, body...), "\n\n"...), "not base64!"...),
		"signature truncated":     append(append(append([]byte{}, body...), "\n\n"...), sig[:len(sig)/2]...),
		"empty":                   nil,
		"oversized":               bytes.Repeat([]byte("a"), maxServerList+1),
	}
	for name, raw := range tests {
		if _, err := ParseSignedServerList(raw, pinnedKey(t)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Content checks run after the signature check; lists here are signed by
// the test key, so only the content decides.
func TestHostileContentIsRejected(t *testing.T) {
	region := func(id, ip, cn string) string {
		return `{"regions":[{"id":"` + id + `","port_forward":true,"servers":{"wg":[{"ip":"` + ip + `","cn":"` + cn + `"}],"meta":[{"ip":"1.2.3.4","cn":"m"}]}}]}`
	}
	tests := map[string]string{
		"not JSON":                       `{"regions":`,
		"no regions":                     `{"regions":[]}`,
		"region id with /":               region("uk/../x", "1.2.3.4", "london1"),
		"empty region id":                region("", "1.2.3.4", "london1"),
		"private address":                region("uk", "10.0.0.243", "london1"),
		"loopback address":               region("uk", "127.0.0.1", "london1"),
		"IPv6 address":                   region("uk", "2001:db8::1", "london1"),
		"unspecified":                    region("uk", "0.0.0.0", "london1"),
		"name with a space":              region("uk", "1.2.3.4", "london 1"),
		"name with a slash":              region("uk", "1.2.3.4", "london/1"),
		"name too long":                  region("uk", "1.2.3.4", strings.Repeat("a", 64)),
		"name starts with -":             region("uk", "1.2.3.4", "-london"),
		"region name outside pvt.site":   strings.Replace(region("uk", "1.2.3.4", "london1"), `"port_forward"`, `"dns":"evil.example.com","port_forward"`, 1),
		"region name pvt.site lookalike": strings.Replace(region("uk", "1.2.3.4", "london1"), `"port_forward"`, `"dns":"uk.pvt.site.evil.com","port_forward"`, 1),
	}
	for name, body := range tests {
		if _, err := ParseSignedServerList(sign(t, body), &testKey().PublicKey); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := region("uk", "1.2.3.4", "london411")
	if _, err := ParseSignedServerList(sign(t, good), &testKey().PublicKey); err != nil {
		t.Errorf("valid list rejected: %v", err)
	}
}

func TestUsableSkipsRegionsWithoutPortForwardingOrServers(t *testing.T) {
	body := `{"regions":[
		{"id":"nopf","port_forward":false,"servers":{"wg":[{"ip":"1.2.3.4","cn":"a"}],"meta":[{"ip":"1.2.3.4","cn":"a"}]}},
		{"id":"down","port_forward":true,"offline":true,"servers":{"wg":[{"ip":"1.2.3.4","cn":"a"}],"meta":[{"ip":"1.2.3.4","cn":"a"}]}},
		{"id":"nowg","port_forward":true,"servers":{"meta":[{"ip":"1.2.3.4","cn":"a"}]}},
		{"id":"good","port_forward":true,"servers":{"wg":[{"ip":"1.2.3.4","cn":"a"}],"meta":[{"ip":"1.2.3.4","cn":"a"}]}}]}`
	list, err := ParseSignedServerList(sign(t, body), &testKey().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	usable, unknown := list.Usable([]string{"nopf", "down", "nowg", "good"}, true)
	if got := ids(usable); len(got) != 1 || got[0] != "good" || len(unknown) != 0 {
		t.Errorf("usable = %v, unknown = %v; want [good], []", got, unknown)
	}
	// Without port forwarding, a region without it is fine.
	usable, _ = list.Usable([]string{"nopf", "down", "nowg", "good"}, false)
	if got := ids(usable); len(got) != 2 || got[0] != "nopf" || got[1] != "good" {
		t.Errorf("without port forwarding, usable = %v; want [nopf good]", got)
	}
}

func TestFetchServerList(t *testing.T) {
	good := sign(t, `{"regions":[{"id":"uk","servers":{}}]}`)
	var status int
	var body []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	key := &testKey().PublicKey

	status, body = http.StatusOK, good
	list, raw, err := FetchServerList(context.Background(), srv.Client(), srv.URL, key)
	if err != nil || list.Regions[0].ID != "uk" || !bytes.Equal(raw, good) {
		t.Fatalf("good list: %v", err)
	}
	for name, tc := range map[string]struct {
		status int
		body   []byte
		want   string
	}{
		"server error": {http.StatusBadGateway, good, "HTTP 502"},
		"oversized":    {http.StatusOK, bytes.Repeat([]byte("a"), maxServerList+1), "larger than"},
		"bad sig":      {http.StatusOK, bytes.Replace(good, []byte("uk"), []byte("us"), 1), "signature is invalid"},
	} {
		status, body = tc.status, tc.body
		if _, _, err := FetchServerList(context.Background(), srv.Client(), srv.URL, key); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	if _, _, err := FetchServerList(context.Background(), srv.Client(), "http://127.0.0.1:1/", key); err == nil {
		t.Error("unreachable server: no error")
	}
}

func TestListCache(t *testing.T) {
	key := &testKey().PublicKey
	now := time.Now()
	c := ListCache{Path: filepath.Join(t.TempDir(), "serverlist"), MaxAge: DefaultListMaxAge, Now: func() time.Time { return now }}

	if _, err := c.Load(key); !errors.Is(err, ErrNoUsableCache) {
		t.Errorf("empty cache: err = %v", err)
	}
	if err := c.Save(sign(t, `{"regions":[{"id":"uk","servers":{}}]}`)); err != nil {
		t.Fatal(err)
	}
	if list, err := c.Load(key); err != nil || list.Regions[0].ID != "uk" {
		t.Errorf("fresh cache: %v", err)
	}
	now = now.Add(DefaultListMaxAge + time.Minute)
	if _, err := c.Load(key); !errors.Is(err, ErrNoUsableCache) {
		t.Errorf("stale cache: err = %v", err)
	}
	now = time.Now()
	if err := os.WriteFile(c.Path, []byte("tampered\n\nAAAA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Load(key); err == nil || !strings.Contains(err.Error(), "cached server list") {
		t.Errorf("tampered cache: err = %v", err)
	}
	if err := (ListCache{Path: "/nonexistent/dir/serverlist"}).Save([]byte("x")); err == nil {
		t.Error("save to a missing directory: no error")
	}
}

func FuzzParseServerList(f *testing.F) {
	raw, err := os.ReadFile(realList)
	if err != nil {
		f.Fatal(err)
	}
	body, _, _ := bytes.Cut(raw, []byte("\n\n"))
	f.Add(body[:2000])
	f.Add([]byte(`{"regions":[{"id":"uk","servers":{"wg":[{"ip":"1.2.3.4","cn":"a"}]}}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		list, err := parseServerList(body)
		if err != nil {
			return
		}
		// Whatever is accepted must be safe to put into TLS and WireGuard settings.
		for _, r := range list.Regions {
			if !regionIDPattern.MatchString(r.ID) || (r.DNS != "" && !regionDNSPattern.MatchString(r.DNS)) {
				t.Fatalf("accepted region %q (%q)", r.ID, r.DNS)
			}
			for _, s := range append(r.Servers.WireGuard, r.Servers.Meta...) {
				if !s.IP.Is4() || s.IP.IsPrivate() || !s.IP.IsGlobalUnicast() || !cnPattern.MatchString(s.CN) {
					t.Fatalf("accepted server %+v", s)
				}
			}
		}
	})
}

func FuzzParseSignedServerList(f *testing.F) {
	raw, err := os.ReadFile(realList)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw[len(raw)-600:])
	f.Add([]byte("{}\n\n"))
	key := pinnedKey(f)
	f.Fuzz(func(t *testing.T, raw []byte) {
		// Nothing but the real, unmodified list can pass the pinned key.
		if _, err := ParseSignedServerList(raw, key); err == nil {
			t.Fatalf("accepted a list not signed by PIA (%d bytes)", len(raw))
		}
	})
}

func ids(rs []Region) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.ID)
	}
	return out
}
