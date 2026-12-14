// Package firewall is piavpn's kill switch: an nftables table that drops
// every packet not explicitly allowed, so traffic can leave the container
// only through the WireGuard tunnel.
//
// The ruleset is a commented template (piavpn.nft.tmpl) rendered from a Spec
// and applied atomically with "nft -f -". Every change re-applies the whole
// table, so there is a single source of truth and no partial state.
//
// Verify checks a live ruleset against the kill switch's invariants (the
// same checks run in CI and at runtime), and Repair re-applies the table if
// anything changes it.
//
// A second, fixed table (egress.nft) sits on eth0's egress hook and drops
// frames that bypass the IP stack, which a process with NET_RAW can write
// through a packet socket: ApplyEgress, VerifyEgress, RawFramesDropped.
package firewall
