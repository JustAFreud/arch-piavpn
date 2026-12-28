// Package state keeps what piavpn must remember across restarts, in a JSON
// file. On the /state volume it holds:
//
//   - the forwarded port's lease and the server it belongs to, so a restart
//     reconnects there and keeps the same port. The lease's payload, made by
//     PIA, contains the token it was asked for with;
//   - the addresses PIA's API names resolved to, for when DoH is down.
//
// PIA's token goes in a file of its own under /run, in memory, so a restart
// of piavpn's core does not log in again (cmd/piavpn, openStores).
//
// It never holds the WireGuard private key, which lives only in memory.
//
// In memory the token, payload and signature are config.Secrets, which
// never print; only the file holds their values. The file is written
// atomically (a new file, then a rename) with mode 0600.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

// Version is the file's schema version. A file with another version is
// ignored (and replaced on the next save): everything in it can be fetched
// again.
const Version = 1

// maxSize caps the file; a real one is about 2 KB.
const maxSize = 64 << 10

// State is everything remembered.
type State struct {
	Token    Token
	Lease    Lease
	Resolved map[string]Resolved // by host name
}

// Token is PIA's API token and when it was issued, or, without one, when PIA
// refused the login; and for which account (a hash of the username, so a
// changed username never reuses it).
type Token struct {
	Value   config.Secret
	Fetched time.Time
	Refused time.Time
	Account string
}

// Lease is a forwarded port. The payload and signature are valid only on
// the server that issued them.
type Lease struct {
	Region, Server string     // region id, and the server's certificate name
	ServerIP       netip.Addr // its WireGuard address, which serves port forwarding
	Port           uint16
	Obtained       time.Time // when PIA issued it
	Expires        time.Time
	Payload        config.Secret
	Signature      config.Secret
}

// IsSet reports whether there is a lease.
func (l Lease) IsSet() bool { return l.Port != 0 && l.Payload.IsSet() }

// Resolved is a name's addresses and when they were looked up.
type Resolved struct {
	Addrs []netip.Addr
	At    time.Time
}

// Store reads and writes the state file. It is safe for concurrent use.
type Store struct {
	Path string
	mu   sync.Mutex
}

// Load returns the saved state. A missing file, or one with another
// schema version, is an empty state. A damaged file is an error, with an
// empty state: the caller logs it and carries on.
func (s *Store) Load() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// Update changes the saved state with fn and writes it.
func (s *Store) Update(fn func(*State)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, _ := s.load() // a damaged file is replaced
	fn(&st)
	return s.save(st)
}

func (s *Store) load() (State, error) {
	empty := State{Resolved: map[string]Resolved{}}
	data, err := readLimited(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return empty, fmt.Errorf("%s is damaged: %w", s.Path, err)
	}
	if f.Version != Version {
		return empty, nil
	}
	return f.state(), nil
}

func (s *Store) save(st State) error {
	data, err := json.MarshalIndent(fileOf(st), "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	return WriteFile(s.Path, data, 0o600)
}

// WriteFile replaces the file at path atomically: a crash leaves the old one
// or the new one, never half of one. The data goes to path.tmp first and is
// flushed to disk, so the renamed file is never empty.
func WriteFile(path string, data []byte, perm fs.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm) //nolint:gosec // piavpn's own fixed paths
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readLimited(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxSize {
		return nil, fmt.Errorf("%s is %d bytes, more than a state file can be", path, info.Size())
	}
	return os.ReadFile(path) //nolint:gosec // a fixed path under /state
}

// file is the JSON form, the only place secrets appear as plain strings.
type file struct {
	Version  int                 `json:"version"`
	Token    *fileToken          `json:"token,omitempty"`
	Lease    *fileLease          `json:"lease,omitempty"`
	Resolved map[string]Resolved `json:"resolved,omitempty"`
}

type fileToken struct {
	Value   string    `json:"value"`
	Fetched time.Time `json:"fetched"`
	Refused time.Time `json:"refused,omitzero"`
	Account string    `json:"account"`
}

type fileLease struct {
	Region    string     `json:"region"`
	Server    string     `json:"server"`
	ServerIP  netip.Addr `json:"server_ip"`
	Port      uint16     `json:"port"`
	Obtained  time.Time  `json:"obtained"`
	Expires   time.Time  `json:"expires"`
	Payload   string     `json:"payload"`
	Signature string     `json:"signature"`
}

func fileOf(st State) file {
	f := file{Version: Version, Resolved: st.Resolved}
	if t := st.Token; t.Value.IsSet() || !t.Refused.IsZero() {
		f.Token = &fileToken{t.Value.Value(), t.Fetched, t.Refused, t.Account}
	}
	if l := st.Lease; l.IsSet() {
		f.Lease = &fileLease{l.Region, l.Server, l.ServerIP, l.Port, l.Obtained, l.Expires, l.Payload.Value(), l.Signature.Value()}
	}
	return f
}

func (f file) state() State {
	st := State{Resolved: f.Resolved}
	if st.Resolved == nil {
		st.Resolved = map[string]Resolved{}
	}
	if f.Token != nil {
		st.Token = Token{config.NewSecret(f.Token.Value), f.Token.Fetched, f.Token.Refused, f.Token.Account}
	}
	if l := f.Lease; l != nil {
		st.Lease = Lease{l.Region, l.Server, l.ServerIP, l.Port, l.Obtained, l.Expires, config.NewSecret(l.Payload), config.NewSecret(l.Signature)}
	}
	return st
}
