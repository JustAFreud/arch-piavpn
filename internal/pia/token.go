package pia

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/state"
)

// TokenURL issues login tokens for the WireGuard API.
const TokenURL = "https://www.privateinternetaccess.com/api/client/v2/token" //nolint:gosec // a URL, not a credential

// A token lasts 24 hours; it is renewed after 20, leaving time for retries.
const tokenRefreshAfter = 20 * time.Hour

// maxResponse bounds PIA's small JSON answers.
const maxResponse = 64 << 10

// Tokens are opaque; this only rules out anything that could not be one.
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)

const minToken, maxToken = 16, 1024

// ErrBadCredentials means PIA refused the username or password. Retrying
// quickly will not help and may get the account rate-limited.
var ErrBadCredentials = errors.New("PIA refused the username or password")

// refusedWait is how long Token does not log in again after PIA refused the
// credentials, whoever asks. The supervisor waits at least as long by itself;
// the port forwarder would try again within a minute.
const refusedWait = 30 * time.Minute

// StatusError is an unexpected HTTP status from PIA.
type StatusError struct {
	Op     string
	Status int
}

func (e *StatusError) Error() string { return fmt.Sprintf("%s: HTTP %d", e.Op, e.Status) }

// TokenRejected reports whether err is PIA refusing the token, so only a new
// one can help.
func TokenRejected(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && (se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden)
}

// requestToken logs in and returns a new token.
func requestToken(ctx context.Context, hc *http.Client, url string, user, pass config.Secret) (config.Secret, error) {
	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	_ = w.WriteField("username", user.Value()) // writes to a buffer cannot fail
	_ = w.WriteField("password", pass.Value())
	_ = w.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &form)
	if err != nil {
		return config.Secret{}, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())

	resp, err := hc.Do(req)
	if err != nil {
		// Go quotes an answer that is not valid HTTP, which may echo the login.
		return config.Secret{}, fmt.Errorf("requesting a token: %w", redact(err, user, pass))
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return config.Secret{}, ErrBadCredentials
	case resp.StatusCode != http.StatusOK:
		return config.Secret{}, &StatusError{"requesting a token", resp.StatusCode}
	}
	body, err := readLimited(resp, maxResponse)
	if err != nil {
		return config.Secret{}, fmt.Errorf("requesting a token: %w", redact(err, user, pass))
	}
	var answer struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return config.Secret{}, errors.New("requesting a token: the answer is not valid JSON")
	}
	// PIA has been seen to answer "null" instead of failing.
	if answer.Token == "null" || len(answer.Token) < minToken || len(answer.Token) > maxToken || !tokenPattern.MatchString(answer.Token) {
		return config.Secret{}, errors.New("requesting a token: PIA sent no usable token")
	}
	return config.NewSecret(answer.Token), nil
}

// TokenSource hands out a login token, requesting a new one only when the
// current one is old or was rejected.
type TokenSource struct {
	HTTP               *http.Client
	URL                string // TokenURL, or a test server
	Username, Password config.Secret
	State              *state.Store     // keeps the token, or its refusal, across core restarts (under /run); nil: memory only
	Now                func() time.Time // for tests; nil means time.Now

	mu      sync.Mutex
	token   config.Secret
	fetched time.Time
	refused time.Time // when PIA last refused the credentials
	loaded  bool      // the saved token was looked at
}

// Token returns a valid token, requesting one if needed. For refusedWait after
// PIA refused the credentials, it returns ErrBadCredentials without asking.
func (s *TokenSource) Token(ctx context.Context) (config.Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadSaved()
	now := s.now()
	// A clock that jumped backwards also means "renew".
	if age := now.Sub(s.fetched); s.token.IsSet() && age >= 0 && age < tokenRefreshAfter {
		return s.token, nil
	}
	if since := now.Sub(s.refused); since >= 0 && since < refusedWait {
		return config.Secret{}, ErrBadCredentials
	}
	t, err := requestToken(ctx, s.HTTP, s.URL, s.Username, s.Password)
	if errors.Is(err, ErrBadCredentials) {
		s.refused = now
		s.save(state.Token{Refused: now, Account: s.account()}) // a restarted core waits too
	}
	if err != nil {
		return config.Secret{}, err
	}
	s.token, s.fetched = t, now
	s.save(state.Token{Value: t, Fetched: now, Account: s.account()})
	return t, nil
}

// Invalidate drops the current token after PIA rejected it.
func (s *TokenSource) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loaded = true // never fall back to the saved one
	s.token = config.Secret{}
	s.save(state.Token{})
}

// loadSaved takes the saved token, or its refusal, once, if it belongs to
// this account.
func (s *TokenSource) loadSaved() {
	if s.loaded || s.State == nil {
		return
	}
	s.loaded = true
	st, err := s.State.Load()
	if err == nil && st.Token.Account == s.account() {
		s.token, s.fetched, s.refused = st.Token.Value, st.Token.Fetched, st.Token.Refused
	}
}

// save keeps t in the state file. Failing to is not an error for the
// caller: the token is still good, and the next restart logs in again.
func (s *TokenSource) save(t state.Token) {
	if s.State != nil {
		_ = s.State.Update(func(st *state.State) { st.Token = t })
	}
}

// account identifies the username without storing it, so a token is never
// reused for another account. It is kept only under /run, next to the
// secret files it comes from (cmd/piavpn, openStores): PIA usernames are
// short, and the hash gives the username away.
func (s *TokenSource) account() string {
	sum := sha256.Sum256([]byte(s.Username.Value()))
	return hex.EncodeToString(sum[:8])
}

func (s *TokenSource) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
