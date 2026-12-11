package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/supervisor"
)

// Gateway is the tunnel the API reports on and controls
// (supervisor.Supervisor).
type Gateway interface {
	Status() supervisor.Status
	Running() bool
	Stop()
	Start()
	Reconnect()
}

// Server holds what the handlers need. Its handlers are safe for
// concurrent use.
type Server struct {
	Gateway Gateway
	// ServerList returns PIA's server list, for "piavpn regions".
	ServerList func(ctx context.Context) (*pia.ServerList, error)
	// Configured is PIA_REGIONS, marked in the regions list.
	Configured []string
	// Username and Password turn on basic auth for the control API. The
	// command socket needs none: only root can open it.
	Username string
	Password config.Secret
	Log      *slog.Logger

	mu          sync.Mutex
	lastRefusal time.Time // when a refused request was last logged
	refusals    int       // refused since then
}

// maxBody bounds request bodies. The largest valid one, a JSON status with
// some whitespace, is well under 100 bytes.
const maxBody = 1024

// ControlAPI returns the handler for the gluetun-compatible control API.
func (s *Server) ControlAPI() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/vpn/status", s.getVPNStatus)
	mux.HandleFunc("PUT /v1/vpn/status", s.putVPNStatus)
	mux.HandleFunc("GET /v1/portforward", s.getPort)
	mux.HandleFunc("GET /v1/openvpn/portforwarded", s.getPort) // the older name, still polled
	mux.HandleFunc("GET /v1/publicip/ip", s.getPublicIP)
	return localOnly(s.authorized(limitBody(mux)))
}

// Commands returns the handler for the command socket.
func (s *Server) Commands() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /stop", s.stop)
	mux.HandleFunc("POST /start", s.start)
	mux.HandleFunc("POST /reconnect", s.reconnect)
	mux.HandleFunc("GET /regions", s.regions)
	mux.HandleFunc("GET /runtime", s.runtimeStats)
	return limitBody(mux)
}

// ---- The control API ----

func (s *Server) getVPNStatus(w http.ResponseWriter, _ *http.Request) {
	status := "running"
	if !s.Gateway.Running() {
		status = "stopped"
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": status})
}

// putVPNStatus sets the wanted state, as gluetun's clients expect:
// "stopped" takes the tunnel down (the network stays closed), and
// "running" after it connects again, to another server. qBittorrent's image
// sends exactly that pair when it gets no usable port.
func (s *Server) putVPNStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if mbe := (*http.MaxBytesError)(nil); errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, `the body must be {"status":"running"} or {"status":"stopped"}`)
		return
	}
	switch req.Status {
	case "stopped":
		if s.Gateway.Running() {
			s.Log.Info("control API: stop requested")
		}
		s.Gateway.Stop()
	case "running":
		if !s.Gateway.Running() {
			s.Log.Info("control API: start requested")
		}
		s.Gateway.Start()
	default:
		writeError(w, http.StatusBadRequest, `status must be "running" or "stopped"`)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"outcome": req.Status})
}

// getPort reports the forwarded port: 0 until it is bound and open in the
// firewall, while not connected, and always with port forwarding off.
// qBittorrent's image treats 0 as "no port yet".
func (s *Server) getPort(w http.ResponseWriter, _ *http.Request) {
	var port uint16
	if st := s.Gateway.Status(); st.State == supervisor.Connected && st.Port != nil {
		port = st.Port.Port
	}
	writeJSON(w, http.StatusOK, map[string]uint16{"port": port})
}

// getPublicIP answers what gluetun's clients log. piavpn does not look up
// its exit address (that would need an outside service), so public_ip is
// empty; region is the connected PIA region.
func (s *Server) getPublicIP(w http.ResponseWriter, _ *http.Request) {
	region := ""
	if st := s.Gateway.Status(); st.State == supervisor.Connected {
		region = st.Region
	}
	writeJSON(w, http.StatusOK, map[string]string{"public_ip": "", "region": region, "country": "", "city": ""})
}

// localOnly refuses requests that name another host: a web page that
// points its own name at 127.0.0.1 (DNS rebinding) could otherwise reach
// the API from a browser in the namespace.
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "127.0.0.1" && host != "localhost" {
			writeError(w, http.StatusForbidden, "use http://127.0.0.1:8000")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authorized requires basic auth when a username is set. The 401 body
// starts with "Unauthorized": qBittorrent's image checks for that.
func (s *Server) authorized(next http.Handler) http.Handler {
	if s.Username == "" {
		return next
	}
	wantUser, wantPass := []byte(s.Username), []byte(s.Password.Value())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		// Constant time, and both are always compared, so timing shows at
		// most the lengths: harmless for a 12-128 character password.
		match := subtle.ConstantTimeCompare([]byte(user), wantUser) &
			subtle.ConstantTimeCompare([]byte(pass), wantPass)
		if !ok || match != 1 {
			s.logRefusal()
			w.Header().Set("WWW-Authenticate", `Basic realm="piavpn"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// logRefusal logs refused requests at most once a minute, so a client with
// the wrong password cannot flood the log.
func (s *Server) logRefusal() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refusals++
	if now := time.Now(); now.Sub(s.lastRefusal) >= time.Minute {
		s.Log.Warn("control API: refused requests with wrong or missing credentials; GLUETUN_CONTROL_SERVER_USERNAME and _PASSWORD in qBittorrent's service must match CONTROL_API_USERNAME and its password", "refused", s.refusals)
		s.lastRefusal, s.refusals = now, 0
	}
}

// ---- The command socket ----

func (s *Server) stop(w http.ResponseWriter, _ *http.Request) {
	if !s.Gateway.Running() {
		reply(w, "already stopped")
		return
	}
	s.Log.Info("command: stop")
	s.Gateway.Stop()
	reply(w, "stopping: the tunnel goes down and the network stays closed until 'piavpn start'")
}

func (s *Server) start(w http.ResponseWriter, _ *http.Request) {
	if s.Gateway.Running() {
		reply(w, "already running")
		return
	}
	s.Log.Info("command: start")
	s.Gateway.Start()
	reply(w, "starting: connecting to another server; 'piavpn status' shows when it is up")
}

func (s *Server) reconnect(w http.ResponseWriter, _ *http.Request) {
	if !s.Gateway.Running() {
		writeError(w, http.StatusConflict, "the tunnel is stopped; use 'piavpn start'")
		return
	}
	s.Log.Info("command: reconnect")
	s.Gateway.Reconnect()
	reply(w, "reconnecting to another server (at most once a minute); 'piavpn status' shows when it is up")
}

// Region is one line of "piavpn regions".
type Region struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	PortForward bool   `json:"port_forward"`
	Offline     bool   `json:"offline"`
	Configured  bool   `json:"configured"` // in PIA_REGIONS
}

func (s *Server) regions(w http.ResponseWriter, r *http.Request) {
	list, err := s.ServerList(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "getting PIA's server list: "+err.Error())
		return
	}
	out := make([]Region, 0, len(list.Regions))
	for _, rg := range list.Regions {
		out = append(out, Region{ID: rg.ID, Name: rg.Name, PortForward: rg.PortForward, Offline: rg.Offline,
			Configured: slices.Contains(s.Configured, rg.ID)})
	}
	slices.SortFunc(out, func(a, b Region) int { return strings.Compare(a.ID, b.ID) })
	writeJSON(w, http.StatusOK, map[string][]Region{"regions": out})
}

// ---- Helpers ----

// limitBody caps every request body at maxBody bytes.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the client went away; nothing to do
}

func reply(w http.ResponseWriter, message string) {
	writeJSON(w, http.StatusOK, map[string]string{"message": message})
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
