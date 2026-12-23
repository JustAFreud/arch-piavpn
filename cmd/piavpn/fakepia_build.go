//go:build fakepia

// A test build ("go build -tags fakepia"): piavpn trusts the fake PIA of the
// end-to-end tests (test/fakepia) instead of the real one, reading the fake's
// anchors from /fakepia. Never used for the published image: the release and
// CI refuse one that is (scripts/check-release-image.sh).
package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/JustAFreud/arch-piavpn/internal/config"
	"github.com/JustAFreud/arch-piavpn/internal/pia"
	"github.com/JustAFreud/arch-piavpn/internal/portforward"
)

const fakepiaAnchors = "/fakepia"

func init() {
	version += "+fakepia"
	testBuild = true
	// End-to-end tests watch port forwarding bind, fail and recover in
	// seconds instead of minutes.
	if os.Getenv("PIAVPN_TEST_FAST_PF") == "1" {
		portforward.BindInterval, portforward.RetryMin, portforward.RetryMax = 10*time.Second, 2*time.Second, 10*time.Second
	}
	loadTarget = func() (piaTarget, error) {
		ca, err := readPool("ca.pem")
		if err != nil {
			return piaTarget{}, err
		}
		public, err := readPool("public-ca.pem")
		if err != nil {
			return piaTarget{}, err
		}
		data, err := os.ReadFile(filepath.Join(fakepiaAnchors, "list-key.pem"))
		if err != nil {
			return piaTarget{}, err
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return piaTarget{}, errors.New("list-key.pem is not PEM")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return piaTarget{}, err
		}
		rsaKey, ok := key.(*rsa.PublicKey)
		if !ok {
			return piaTarget{}, errors.New("list-key.pem is not an RSA key")
		}
		target := piaTarget{tokenURL: pia.TokenURL, listURL: pia.ServerListURL, ca: ca, listKey: rsaKey, publicRoots: public}
		// In DNS modes other than doh, piavpn's own lookups still use DoH:
		// the provider's, which the tests cannot reach. They use the fake's.
		if ip := os.Getenv("PIAVPN_TEST_BOOTSTRAP_DOH"); ip != "" {
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				return piaTarget{}, fmt.Errorf("PIAVPN_TEST_BOOTSTRAP_DOH: %w", err)
			}
			target.bootstrapDoH = []config.Upstream{{Addr: addr, Path: "/dns-query", TLSName: "doh.fakepia.test"}}
		}
		return target, nil
	}
}

func readPool(name string) (*x509.CertPool, error) {
	data, err := os.ReadFile(filepath.Join(fakepiaAnchors, name)) //nolint:gosec // fixed names in the anchors directory
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(data) {
		return nil, errors.New(name + " holds no certificate")
	}
	return p, nil
}
