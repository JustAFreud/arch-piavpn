package api

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testLimits are ControlAPILimits, made short.
var testLimits = Limits{ReadHeader: 300 * time.Millisecond, Read: time.Second, Write: time.Second,
	Idle: time.Second, MaxHeader: 4096, MaxConns: 2}

// serve runs Serve on a free loopback port until the test ends, and returns
// the address.
func serve(t *testing.T, h http.Handler, lim Limits) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Serve(ctx, "test API", func() (net.Listener, error) { return l, nil }, h, lim, slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return after the context ended")
		}
	})
	return l.Addr().String()
}

func controlAPI() http.Handler { return newServer(&fakeGateway{st: connected()}, nil).ControlAPI() }

// A client that never finishes its headers is cut off (slowloris).
func TestSlowHeadersAreCutOff(t *testing.T) {
	addr := serve(t, controlAPI(), testLimits)
	c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "GET /v1/portforward HTTP/1.1\r\nHost: 127.0.0.1\r\n"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadAll(c) // returns when the server closes the connection
	if took := time.Since(start); err != nil || took > 3*time.Second {
		t.Errorf("connection held for %s (err %v); want it closed after about %s", took, err, testLimits.ReadHeader)
	}
}

func TestOversizedHeadersAreRefused(t *testing.T) {
	addr := serve(t, controlAPI(), testLimits)
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "http://"+addr+"/v1/portforward", nil)
	req.Host = "127.0.0.1"
	req.Header.Set("X-Padding", strings.Repeat("a", 64<<10))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("status %d, want 431", resp.StatusCode)
	}
}

func TestOversizedBodyIsRefused(t *testing.T) {
	addr := serve(t, controlAPI(), testLimits)
	body := `{"status":"stopped"` + strings.Repeat(" ", 1<<20) + `}`
	req, _ := http.NewRequestWithContext(context.Background(), "PUT", "http://"+addr+"/v1/vpn/status", strings.NewReader(body))
	req.Host = "127.0.0.1"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("status %d, want 413", resp.StatusCode)
	}
}

// Idle connections beyond MaxConns wait; they never starve the server for
// good, because each held one is cut off after ReadHeader.
func TestConnectionLimit(t *testing.T) {
	addr := serve(t, controlAPI(), testLimits)
	for range testLimits.MaxConns + 3 {
		c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp4", addr) // connect, send nothing
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	client := &http.Client{Timeout: 10 * time.Second}
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "http://"+addr+"/v1/portforward", nil)
	req.Host = "127.0.0.1"
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("a request behind idle connections failed: %v", err)
	}
	_ = resp.Body.Close()
	if took := time.Since(start); resp.StatusCode != 200 || took < testLimits.ReadHeader/2 {
		t.Errorf("status %d after %s; want 200 once a slot freed (after about %s)", resp.StatusCode, took, testLimits.ReadHeader)
	}
}

// If the port is taken, Serve keeps trying instead of giving up.
func TestServeRetriesListening(t *testing.T) {
	old := relistenDelay
	relistenDelay = 50 * time.Millisecond
	t.Cleanup(func() { relistenDelay = old })

	var attempts atomic.Int32
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := func() (net.Listener, error) {
		if attempts.Add(1) < 3 {
			return nil, errors.New("address already in use")
		}
		return l, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, "test API", listen, controlAPI(), testLimits, slog.New(slog.NewTextHandler(io.Discard, nil)))
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "http://"+l.Addr().String()+"/v1/vpn/status", nil)
	req.Host = "127.0.0.1"
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never served: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := attempts.Load(); n != 3 {
		t.Errorf("%d listen attempts, want 3", n)
	}
}

func TestListenSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "ctl.sock")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("left by an earlier run"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := ListenSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode %v, want a 0600 socket", fi.Mode())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, "command socket", func() (net.Listener, error) { return l, nil },
		newServer(&fakeGateway{st: connected()}, nil).Commands(), testLimits, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c, err := (&net.Dialer{}).DialContext(context.Background(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "POST /reconnect HTTP/1.1\r\nHost: piavpn\r\nContent-Length: 0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("reconnect over the socket: %d", resp.StatusCode)
	}
}
