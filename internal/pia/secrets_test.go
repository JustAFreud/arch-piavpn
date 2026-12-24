package pia

import (
	"context"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// secretPart returns the longest stretch of secret, minSecretPart
// characters or more, that text contains ("" if none).
func secretPart(text, secret string) string {
	best := ""
	for i := range secret {
		for j := len(secret); j-i > len(best) && j-i >= minSecretPart; j-- {
			if strings.Contains(text, secret[i:j]) {
				best = secret[i:j]
				break
			}
		}
	}
	return best
}

// malformed answers with bytes that are not valid HTTP. Go's HTTP client quotes
// those in its error.
func malformed(answer func(*http.Request) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		text := answer(r) // reads the form, before the connection is taken over
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		_, _ = conn.Write([]byte(text + "\r\n\r\n"))
		_ = conn.Close()
	}
}

// Errors go to the log, so they must not carry the login, the token or the
// port forwarding payload, or any part of them, even when a server echoes them
// back: in a redirect's Location header, in an answer's status or message, or
// in one that is not HTTP at all, whole or cut short (found by the security validations, V-01 of
// both). The secrets are as long as real ones: errors cut quoted text at
// 64 characters, and a short test secret would always be quoted whole.
func TestServerCallErrorsNeverCarrySecrets(t *testing.T) {
	sum := sha512.Sum512([]byte("piavpn test token"))
	token := hex.EncodeToString(sum[:]) // 128 characters, not periodic
	body, _ := json.Marshal(map[string]any{"token": token, "port": 40001, "expires_at": "2027-02-01T00:00:00Z"})
	payload := base64.StdEncoding.EncodeToString(body) // PIA's payload carries the token
	signature := base64.StdEncoding.EncodeToString(sum[:])
	const username, password = "p1234567", `te$t"pa&s\w0rd` //nolint:gosec // made up; no 8 plain characters in a row
	secrets := map[string]string{"token": token, "payload": payload, "signature": signature, "username": username, "password": password,
		"signature as sent": url.QueryEscape(signature), "password as sent": url.QueryEscape(password), "password as Go quotes it": strconv.Quote(password)}
	echo := func(r *http.Request) string {
		var e string
		for _, field := range []string{"pt", "token", "payload", "signature", "username", "password"} {
			e += r.FormValue(field)
		}
		return e
	}
	fromOffset := func(r *http.Request, n int) string {
		e := echo(r)
		return e[min(n, len(e)):]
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
		"status echoing the secret from its 16th character": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"` + fromOffset(r, 16) + `"}`))
		},
		"message echoing the secret from its 16th character": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"ERROR","message":"` + fromOffset(r, 16) + `"}`))
		},
		"bind refusal quoting the token from the payload": func(w http.ResponseWriter, r *http.Request) {
			raw, _ := base64.StdEncoding.DecodeString(r.URL.Query().Get("payload"))
			var p struct{ Token string }
			_ = json.Unmarshal(raw, &p) // addKey and getSignature send no payload: no token
			_, _ = w.Write([]byte(`{"status":"ERROR","message":"token ` + p.Token[min(20, len(p.Token)):] + ` expired"}`))
		},
		"request sent back as it came": malformed(func(r *http.Request) string {
			body, _ := io.ReadAll(r.Body)
			return r.URL.RawQuery + string(body)
		}),
		"no status line":            malformed(echo),
		"invalid status code":       malformed(func(r *http.Request) string { return "HTTP/1.1 " + echo(r) + " x" }),
		"invalid header":            malformed(func(r *http.Request) string { return "HTTP/1.1 200 OK\r\n" + echo(r) }),
		"invalid content length":    malformed(func(r *http.Request) string { return "HTTP/1.1 200 OK\r\nContent-Length: " + echo(r) }),
		"unknown transfer encoding": malformed(func(r *http.Request) string { return "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + echo(r) }),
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
			_, errAdd := (&AddKeyClient{Dial: dial, CA: roots}).AddKey(ctx, server, config.NewSecret(token), wgtypes.Key{})
			_, errSig := pf.GetSignature(ctx, server, config.NewSecret(token))
			errBind := pf.BindPort(ctx, server, &Grant{Port: 40000, Payload: config.NewSecret(payload), Signature: config.NewSecret(signature)})
			_, errLogin := requestToken(ctx, srv.Client(), srv.URL, config.NewSecret(username), config.NewSecret(password))
			for call, err := range map[string]error{"addKey": errAdd, "getSignature": errSig, "bindPort": errBind, "login": errLogin} {
				if err == nil {
					t.Errorf("%s succeeded", call)
					continue
				}
				for name, secret := range secrets {
					if part := secretPart(err.Error(), secret); part != "" {
						t.Errorf("%s: %d characters of the %s in the error: %v", call, len(part), name, err)
					}
				}
			}
		})
	}
}

func TestRedactText(t *testing.T) {
	secret := config.NewSecret("0123456789abcdefghijklmnopqrstuvwxyz")
	tests := map[string]struct{ in, want string }{
		"whole":              {"bad 0123456789abcdefghijklmnopqrstuvwxyz!", "bad <redacted>!"},
		"from the middle":    {"token 456789abcdefgh expired", "token <redacted> expired"},
		"cut short":          {`status "ghijklmnopqrstuvwxyz..."`, `status "<redacted>..."`},
		"twice":              {"0123456789 and klmnopqrst", "<redacted> and <redacted>"},
		"shorter than 8":     {"01234567 is 8, 0123456 is not", "<redacted> is 8, 0123456 is not"},
		"no secret":          {"HTTP 503", "HTTP 503"},
		"secret at the end":  {"x uvwxyz0123", "x uvwxyz0123"}, // not a stretch of the secret
		"adjacent stretches": {"0123456789abcdefghij", "<redacted>"},
	}
	for name, tt := range tests {
		if got := redactText(tt.in, []config.Secret{secret, config.NewSecret("short"), {}}); got != tt.want {
			t.Errorf("%s: redactText(%q) = %q, want %q", name, tt.in, got, tt.want)
		}
	}
}
