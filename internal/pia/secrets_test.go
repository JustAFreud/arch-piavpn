package pia

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

// Errors go to the log, so they must not carry the token or the port
// forwarding payload, even when a server echoes them back: in a redirect's
// Location header, or in an answer's status or message (found by the
// security validation).
func TestServerCallErrorsNeverCarrySecrets(t *testing.T) {
	const token, payload, signature = "faketokenfaketokenfaketoken", "fakepayloadfakepayload", "fakesignaturefakesignature"
	echo := func(r *http.Request) string {
		q := r.URL.Query()
		return q.Get("pt") + q.Get("token") + q.Get("payload") + q.Get("signature")
	}
	handlers := map[string]http.HandlerFunc{
		"HTTP 500 echoing the query": func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "failed: "+r.URL.RawQuery, http.StatusInternalServerError)
		},
		"redirect repeating the query": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, r.URL.String(), http.StatusFound) //nolint:gosec // a hostile server on purpose: it echoes the request
		},
		"redirect to an unsupported scheme": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "gopher://x/?"+r.URL.RawQuery)
			w.WriteHeader(http.StatusPermanentRedirect)
		},
		"redirect to an invalid URL": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://bad host/?"+r.URL.RawQuery)
			w.WriteHeader(http.StatusFound)
		},
		"answer that is not JSON": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("<html>" + r.URL.RawQuery)) //nolint:gosec // a hostile server on purpose: it echoes the request
		},
		"status echoing the secret": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"` + echo(r) + `"}`))
		},
		"message echoing the secret": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"ERROR","message":"bad ` + echo(r) + `"}`))
		},
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(h)
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			server := Server{IP: netip.MustParseAddr("192.0.2.10"), CN: "example.com"} // httptest's certificate name
			pf := &PortForwardClient{Dial: dial, CA: roots}
			_, errAdd := (&AddKeyClient{Dial: dial, CA: roots}).AddKey(ctx, server, config.NewSecret(token), Key{})
			_, errSig := pf.GetSignature(ctx, server, config.NewSecret(token))
			errBind := pf.BindPort(ctx, server, &Grant{Port: 40000, Payload: config.NewSecret(payload), Signature: config.NewSecret(signature)})
			for i, err := range []error{errAdd, errSig, errBind} {
				if err == nil {
					t.Errorf("call %d succeeded", i)
					continue
				}
				for _, secret := range []string{token, payload, signature} {
					if strings.Contains(err.Error(), secret[:12]) {
						t.Errorf("call %d: the error carries a secret: %v", i, err)
					}
				}
			}
		})
	}
}
