package pia

import (
	"encoding/base64"
	"fmt"
)

// Key is a WireGuard (Curve25519) public key.
type Key [32]byte

// ParseKey reads a key in WireGuard's base64 form.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return k, fmt.Errorf("not a WireGuard key (want 32 bytes in base64)")
	}
	copy(k[:], b)
	return k, nil
}

func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }
