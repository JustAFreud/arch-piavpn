package api

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

// FuzzControlAPI sends any request Go's HTTP server can parse to the
// control API, with basic auth on. Whatever comes in: no panic, no 5xx, and
// no change to the tunnel without the right credentials.
func FuzzControlAPI(f *testing.F) {
	for _, seed := range []string{
		"GET /v1/portforward HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n",
		"GET /v1/vpn/status HTTP/1.1\r\nHost: localhost:8000\r\nAuthorization: Basic AUTH\r\n\r\n",
		"PUT /v1/vpn/status HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nAuthorization: Basic AUTH\r\nContent-Type: application/json\r\nContent-Length: 20\r\n\r\n{\"status\":\"stopped\"}",
		"PUT /v1/vpn/status HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nContent-Length: 20\r\n\r\n{\"status\":\"stopped\"}",
		"GET /v1/openvpn/portforwarded HTTP/1.0\r\nHost: evil.example\r\n\r\n",
		"PUT /v1/vpn/status HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nAuthorization: Basic AUTH\r\n\r\n5\r\n{\"sta\r\n0\r\n\r\n",
	} {
		f.Add([]byte(strings.ReplaceAll(seed, "AUTH", base64.StdEncoding.EncodeToString([]byte("qbit:abcdefghij12")))))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
		if err != nil {
			return // the server would have refused it before any handler
		}
		g := &fakeGateway{st: connected()}
		s := newServer(g, nil)
		s.Username, s.Password = "qbit", config.NewSecret("abcdefghij12")
		w := httptest.NewRecorder()
		s.ControlAPI().ServeHTTP(w, r)

		if w.Code >= 500 {
			t.Fatalf("status %d for %q", w.Code, raw)
		}
		user, pass, ok := r.BasicAuth() // as the server decodes it, whatever the spelling
		authorized := ok && user == "qbit" && pass == "abcdefghij12"
		if !authorized && g.calls() != 0 {
			t.Fatalf("the tunnel changed without credentials: %q", raw)
		}
		if w.Code == http.StatusUnauthorized && !strings.HasPrefix(w.Body.String(), "Unauthorized") {
			t.Fatalf("401 body %q does not start with Unauthorized", w.Body.String())
		}
	})
}
