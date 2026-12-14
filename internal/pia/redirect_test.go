package pia

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

type loopbackResolver struct{}

func (loopbackResolver) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// A redirect from the token endpoint must not make piavpn send the login a
// second time, to wherever the answer points (found by the security
// validation, V-02). A 307 or 308 asks for exactly that.
func TestTokenRequestDoesNotFollowRedirects(t *testing.T) {
	const user, pass = "p0000000", "not-a-real-password"
	var mu sync.Mutex
	var leaked bool
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		mu.Lock()
		leaked = leaked || strings.Contains(string(body), pass)
		mu.Unlock()
		http.Error(w, "no", http.StatusTeapot)
	}))
	defer other.Close()
	otherURL, _ := url.Parse(other.URL)

	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
		token := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://elsewhere.example.com:"+otherURL.Port()+"/collect")
			w.WriteHeader(status)
		}))
		tokenURL, _ := url.Parse(token.URL)
		roots := x509.NewCertPool()
		roots.AddCert(token.Certificate())
		roots.AddCert(other.Certificate())
		hc := BootstrapHTTP(loopbackResolver{}, (&net.Dialer{}).DialContext, roots)
		// httptest's certificates are for example.com.
		_, err := requestToken(context.Background(), hc, "https://example.com:"+tokenURL.Port()+"/api/client/v2/token",
			config.NewSecret(user), config.NewSecret(pass))
		token.Close()
		if err == nil || !strings.Contains(err.Error(), "HTTP") {
			t.Errorf("%d: requestToken = %v, want an HTTP status error", status, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if leaked {
		t.Error("the login was sent again, to the redirect's target")
	}
}
