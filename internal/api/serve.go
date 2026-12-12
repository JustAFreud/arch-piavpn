package api

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/net/netutil"
)

// Limits bound what one server accepts. Its clients are local scripts
// sending tiny requests, so anything slow or large is refused early.
type Limits struct {
	ReadHeader time.Duration // to receive the request line and headers (slowloris)
	Read       time.Duration // to receive the whole request
	Write      time.Duration // to answer
	Idle       time.Duration // between requests on one connection
	MaxHeader  int           // bytes of request line and headers
	MaxConns   int           // connections at once; more wait to be accepted
}

var (
	// ControlAPILimits are for the control API.
	ControlAPILimits = Limits{ReadHeader: 5 * time.Second, Read: 10 * time.Second, Write: 10 * time.Second,
		Idle: 30 * time.Second, MaxHeader: 4096, MaxConns: 16}
	// CommandLimits leave time to fetch PIA's server list ("regions").
	CommandLimits = Limits{ReadHeader: 5 * time.Second, Read: 10 * time.Second, Write: time.Minute,
		Idle: 30 * time.Second, MaxHeader: 4096, MaxConns: 4}
)

// relistenDelay is how long Serve waits before trying to listen again.
var relistenDelay = 30 * time.Second

// Serve runs h until ctx ends, on the listener listen returns. If listening
// fails (the port is taken, say) it logs and tries again: piavpn never
// exits over it.
func Serve(ctx context.Context, name string, listen func() (net.Listener, error), h http.Handler, lim Limits, log *slog.Logger) {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: lim.ReadHeader,
		ReadTimeout:       lim.Read,
		WriteTimeout:      lim.Write,
		IdleTimeout:       lim.Idle,
		MaxHeaderBytes:    lim.MaxHeader,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug), // client errors are noise
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	stopped := make(chan struct{})
	go func() { //nolint:gosec // shuts down after ctx ended, so it needs a context of its own
		defer close(stopped)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx) //nolint:contextcheck // ctx has ended; shutting down needs its own
	}()
	defer func() { <-stopped }()

	for ctx.Err() == nil {
		l, err := listen()
		if err != nil {
			log.Error(name+": cannot listen; retrying", "err", err, "in", relistenDelay.String())
			select {
			case <-ctx.Done():
			case <-time.After(relistenDelay):
			}
			continue
		}
		log.Info(name+" listening", "addr", l.Addr().String())
		err = srv.Serve(netutil.LimitListener(l, lim.MaxConns))
		if errors.Is(err, http.ErrServerClosed) {
			return
		}
		log.Error(name+" stopped; listening again", "err", err)
	}
}

// ListenSocket listens on the unix socket at path, replacing one left by an
// earlier run, and lets only its owner (root) use it. Connecting needs
// write permission, which the default umask already withholds from others
// while the socket is created; the chmod makes it explicit.
func ListenSocket(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // also holds the readable status file
		return nil, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("removing the old socket: %w", err)
	}
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}
