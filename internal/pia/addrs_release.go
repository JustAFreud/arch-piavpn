//go:build !fakepia

package pia

// documentationIsPublic is false in every build but the test image's (see
// addrs_fakepia.go). The package's own tests set it while they use the fake
// PIA.
var documentationIsPublic = false
