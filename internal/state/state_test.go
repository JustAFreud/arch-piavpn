package state

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	return &Store{Path: filepath.Join(t.TempDir(), "state", "state.json")}
}

var (
	when  = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	lease = Lease{
		Region: "ca_vancouver", Server: "vancouver420", ServerIP: netip.MustParseAddr("107.182.123.248"),
		Port: 47047, Obtained: when, Expires: when.Add(60 * 24 * time.Hour),
		Payload: config.NewSecret("fake-payload"), Signature: config.NewSecret("fake-signature"),
	}
)

func TestRoundTrip(t *testing.T) {
	s := newStore(t)
	err := s.Update(func(st *State) {
		st.Token = Token{config.NewSecret("token-secret"), when, "acct"}
		st.Lease = lease
		st.Resolved["www.privateinternetaccess.com"] = Resolved{[]netip.Addr{netip.MustParseAddr("203.0.113.7")}, when}
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.Token.Value.Value() != "token-secret" || !st.Token.Fetched.Equal(when) || st.Token.Account != "acct" {
		t.Errorf("token %v", st.Token)
	}
	got := st.Lease
	if got.Port != 47047 || got.Server != "vancouver420" || got.ServerIP != lease.ServerIP || got.Payload.Value() != lease.Payload.Value() ||
		got.Signature.Value() != lease.Signature.Value() || !got.Expires.Equal(lease.Expires) || !got.Obtained.Equal(when) {
		t.Errorf("lease %+v", got)
	}
	if r := st.Resolved["www.privateinternetaccess.com"]; len(r.Addrs) != 1 || !r.At.Equal(when) {
		t.Errorf("resolved %+v", r)
	}
}

// Only root may read the file, and it is replaced whole.
func TestFileIsPrivate(t *testing.T) {
	s := newStore(t)
	if err := s.Update(func(st *State) { st.Lease = lease }); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v, want 0600", info.Mode().Perm())
	}
	if _, err := os.Stat(s.Path + ".tmp"); err == nil {
		t.Error("the temporary file was left behind")
	}
}

// Secrets are in the file (that is its purpose) but never in what prints.
func TestSecretsNeverPrint(t *testing.T) {
	st := State{Token: Token{config.NewSecret("token-secret"), when, "acct"}, Lease: lease}
	for _, out := range []string{fmt.Sprint(st), fmt.Sprintf("%+v", st), fmt.Sprintf("%#v", st)} {
		for _, value := range []string{"token-secret", "fake-payload", "fake-signature"} {
			if strings.Contains(out, value) {
				t.Errorf("printed %s: %s", value, out)
			}
		}
	}
}

func TestMissingDamagedOrOtherVersion(t *testing.T) {
	s := newStore(t)
	if st, err := s.Load(); err != nil || st.Lease.IsSet() || st.Resolved == nil {
		t.Errorf("missing file: %+v, %v", st, err)
	}

	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"damaged":       `{"version":1,"lease":`,
		"other version": `{"version":99,"lease":{"port":1,"payload":"x"}}`,
		"too big":       `{"version":1,"x":"` + strings.Repeat("a", maxSize) + `"}`,
	} {
		if err := os.WriteFile(s.Path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := s.Load()
		if name == "other version" && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if name != "other version" && err == nil {
			t.Errorf("%s: no error", name)
		}
		if st.Lease.IsSet() {
			t.Errorf("%s: a lease was read", name)
		}
		// Saving replaces whatever was there.
		if err := s.Update(func(st *State) { st.Lease = lease }); err != nil {
			t.Fatal(err)
		}
		if st, err := s.Load(); err != nil || st.Lease.Port != 47047 {
			t.Errorf("%s: after saving: %+v, %v", name, st.Lease, err)
		}
	}
}

func TestConcurrentUpdates(t *testing.T) {
	s := newStore(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("host%d.example", i)
			_ = s.Update(func(st *State) { st.Resolved[name] = Resolved{At: when} })
		}()
	}
	wg.Wait()
	st, err := s.Load()
	if err != nil || len(st.Resolved) != 20 {
		t.Errorf("%d names saved, want 20 (%v)", len(st.Resolved), err)
	}
}

func TestClearingTheLease(t *testing.T) {
	s := newStore(t)
	_ = s.Update(func(st *State) { st.Lease = lease })
	_ = s.Update(func(st *State) { st.Lease = Lease{} })
	data, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "payload") {
		t.Errorf("the cleared lease is still in the file:\n%s", data)
	}
}
