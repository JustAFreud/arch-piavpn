// Package assets holds PIA's public trust anchors, embedded in the binary:
// the CA for the WireGuard servers' API and the key that signs the server
// list. See README.md for their sources and how to replace them.
package assets

import (
	"crypto/rsa"
	"crypto/x509"
	_ "embed" // for go:embed
	"encoding/pem"
	"errors"
)

//go:embed ca.rsa.4096.crt
var caPEM []byte

//go:embed regions-pubkey.pem
var regionsKeyPEM []byte

// PIACAPool returns a pool holding only PIA's CA.
func PIACAPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("embedded PIA CA certificate is not valid PEM")
	}
	return pool, nil
}

// RegionsKey returns the RSA key that signs PIA's server list.
func RegionsKey() (*rsa.PublicKey, error) {
	block, _ := pem.Decode(regionsKeyPEM)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("embedded server-list key is not a PEM public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("embedded server-list key is not an RSA key")
	}
	return rsaKey, nil
}
