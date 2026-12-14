package pia

// The fake PIA these tests talk to (test/fakepia) uses the documentation
// ranges, as the test image does (addrs_fakepia.go). Tests of the filter
// itself switch this off (withoutDocumentation).
func init() { documentationIsPublic = true }
