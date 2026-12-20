package fakepia

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// With a KeyDir, a restarted fake keeps what a test build trusts (the two
// CAs and the list key), as real PIA does when a client's host reboots;
// without one, every start has new keys.
func TestKeyDirKeepsWhatATestBuildTrusts(t *testing.T) {
	anchors := func(o Options) map[string][]byte {
		t.Helper()
		p, err := Build(o)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := p.WriteAnchors(dir); err != nil {
			t.Fatal(err)
		}
		files := map[string][]byte{}
		for _, name := range []string{"ca.pem", "public-ca.pem", "list-key.pem"} {
			if files[name], err = os.ReadFile(filepath.Join(dir, name)); err != nil { //nolint:gosec // the test's own folder
				t.Fatal(err)
			}
		}
		return files
	}

	keys := t.TempDir()
	first, again := anchors(Options{KeyDir: keys}), anchors(Options{KeyDir: keys})
	for name := range first {
		if !bytes.Equal(first[name], again[name]) {
			t.Errorf("%s changed across a restart with the same KeyDir", name)
		}
	}
	entries, err := os.ReadDir(keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want 0600 (private keys)", e.Name(), info.Mode().Perm())
		}
	}
	if len(entries) != 3 {
		t.Errorf("KeyDir holds %d files, want 3 (two CAs, the list key)", len(entries))
	}

	fresh := anchors(Options{})
	for name := range first {
		if bytes.Equal(first[name], fresh[name]) {
			t.Errorf("%s: the same without a KeyDir", name)
		}
	}
}
