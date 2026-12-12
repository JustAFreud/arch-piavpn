package assets

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"
)

// The files must match SHA256SUMS, so a changed trust anchor shows up in review.
func TestChecksums(t *testing.T) {
	sums, err := os.ReadFile("SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	embedded := map[string][]byte{"ca.rsa.4096.crt": caPEM, "regions-pubkey.pem": regionsKeyPEM}
	s := bufio.NewScanner(bytes.NewReader(sums))
	checked := 0
	for s.Scan() {
		sum, name, ok := strings.Cut(s.Text(), "  ")
		if !ok {
			t.Fatalf("bad SHA256SUMS line %q", s.Text())
		}
		content, known := embedded[name]
		if !known {
			t.Fatalf("SHA256SUMS lists %s, which is not embedded", name)
		}
		got := sha256.Sum256(content)
		if hex.EncodeToString(got[:]) != sum {
			t.Errorf("%s does not match SHA256SUMS", name)
		}
		checked++
	}
	if checked != len(embedded) {
		t.Errorf("SHA256SUMS covers %d files, want %d", checked, len(embedded))
	}
}

// The CA is PIA's self-signed 4096-bit root, pinned by fingerprint.
func TestPIACA(t *testing.T) {
	const fingerprint = "1fd25658456eab3041fba77ccd398ab8124edcc1b8b2fc1d55fdf6b1bbfc9d70"
	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatal("not PEM")
	}
	sum := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(sum[:]) != fingerprint {
		t.Errorf("CA fingerprint %x, want %s", sum, fingerprint)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.IsCA || cert.Subject.CommonName != "Private Internet Access" {
		t.Errorf("unexpected CA: IsCA=%v subject=%s", cert.IsCA, cert.Subject)
	}
	// Fails a year before expiry, so there is time to plan the replacement.
	if time.Until(cert.NotAfter) < 365*24*time.Hour {
		t.Errorf("the PIA CA expires on %s; see README.md for replacing it", cert.NotAfter.Format(time.DateOnly))
	}
	if _, err := PIACAPool(); err != nil {
		t.Error(err)
	}
}

func TestRegionsKey(t *testing.T) {
	key, err := RegionsKey()
	if err != nil {
		t.Fatal(err)
	}
	if key.N.BitLen() != 2048 {
		t.Errorf("key size %d bits, want 2048", key.N.BitLen())
	}
}
