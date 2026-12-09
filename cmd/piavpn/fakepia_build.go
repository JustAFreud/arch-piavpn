//go:build fakepia

// A test build ("go build -tags fakepia"): piavpn trusts the fake PIA of the
// end-to-end tests (test/fakepia) instead of the real one, reading the fake's
// anchors from /fakepia. Never used for the published image; the hardening
// check fails if it is.
package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	"github.com/JustAFreud/arch-piavpn/internal/pia"
)

const fakepiaAnchors = "/fakepia"

func init() {
	version += "+fakepia"
	testBuild = true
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
		return piaTarget{tokenURL: pia.TokenURL, listURL: pia.ServerListURL, ca: ca, listKey: rsaKey, publicRoots: public}, nil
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
