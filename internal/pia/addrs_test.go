package pia

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/state"
)

// withoutDocumentation makes the filter behave as in the published image.
func withoutDocumentation(t *testing.T) {
	t.Helper()
	documentationIsPublic = false
	t.Cleanup(func() { documentationIsPublic = true })
}

// Only internet addresses are accepted: the special-purpose ranges were let
// through before (found by the security audit, A-009).
func TestIsPublicIPv4(t *testing.T) {
	withoutDocumentation(t)
	notPublic := map[string]string{
		"0.1.2.3":         "this network",
		"10.0.0.1":        "private",
		"100.64.0.1":      "shared address space (carrier-grade NAT, VPN overlays)",
		"127.0.0.1":       "loopback",
		"169.254.1.1":     "link-local",
		"172.16.0.1":      "private",
		"192.0.0.8":       "IETF protocol assignments",
		"192.0.2.1":       "documentation",
		"192.88.99.1":     "6to4 relay anycast (deprecated)",
		"192.168.1.1":     "private",
		"198.18.0.1":      "benchmarking, and proxies' fake-IP pools",
		"198.51.100.1":    "documentation",
		"203.0.113.1":     "documentation",
		"224.0.0.1":       "multicast",
		"240.0.0.1":       "reserved",
		"255.255.255.255": "broadcast",
		"::ffff:1.1.1.1":  "IPv4-mapped IPv6",
		"2606:4700::1111": "IPv6",
	}
	for addr, what := range notPublic {
		if IsPublicIPv4(netip.MustParseAddr(addr)) {
			t.Errorf("%s (%s) accepted", addr, what)
		}
	}
	for _, addr := range []string{"1.1.1.1", "9.9.9.9", "100.63.255.255", "100.128.0.1", "198.17.255.255", "198.20.0.1", "212.102.35.1", "223.255.255.254"} {
		if !IsPublicIPv4(netip.MustParseAddr(addr)) {
			t.Errorf("%s refused", addr)
		}
	}
	if IsPublicIPv4(netip.Addr{}) {
		t.Error("the zero address accepted")
	}
}

// The addresses remembered for when DoH is unreachable come from the state
// file, which is not trusted more than a DoH answer.
func TestCachedResolverFiltersTheStateFile(t *testing.T) {
	withoutDocumentation(t)
	store := stateStore(t)
	now := time.Now()
	const name = "www.privateinternetaccess.com"
	saved := []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("212.102.35.1")}
	if err := store.Update(func(st *state.State) { st.Resolved[name] = state.Resolved{Addrs: saved, At: now} }); err != nil {
		t.Fatal(err)
	}
	r := &CachedResolver{Resolver: &stubResolver{err: errors.New("DoH unreachable")}, State: store, Now: func() time.Time { return now }}
	got, err := r.LookupIPv4(context.Background(), name)
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("212.102.35.1") {
		t.Errorf("LookupIPv4 = %v, %v; want only the public address", got, err)
	}

	if err := store.Update(func(st *state.State) { st.Resolved[name] = state.Resolved{Addrs: saved[:2], At: now} }); err != nil {
		t.Fatal(err)
	}
	if got, err := r.LookupIPv4(context.Background(), name); err == nil {
		t.Errorf("LookupIPv4 = %v; with no public address saved it must fail", got)
	}
}

func TestServerListRefusesSpecialAddresses(t *testing.T) {
	withoutDocumentation(t)
	for _, addr := range []string{"100.64.0.1", "198.18.0.1", "240.0.0.1", "192.0.2.1"} {
		body := `{"regions":[{"id":"uk","port_forward":true,"servers":{"wg":[{"ip":"` + addr + `","cn":"london1"}],"meta":[{"ip":"1.2.3.4","cn":"m"}]}}]}`
		if _, err := parseSignedServerList(sign(t, body), &testKey().PublicKey); err == nil {
			t.Errorf("a server at %s accepted", addr)
		}
	}
}
