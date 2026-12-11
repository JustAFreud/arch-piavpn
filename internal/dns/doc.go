// Package dns is the namespace's resolver: a forwarder on 127.0.0.1:53 (UDP
// and TCP) that sends every query through the tunnel, over DNS-over-HTTPS
// by default, or as plain DNS to fixed resolvers or to PIA's.
//
// Everything in the namespace uses it: the vpn service sets dns: 127.0.0.1,
// and the firewall redirects any other port-53 traffic to it (a hardcoded
// resolver, an edited resolv.conf). Its own upstream traffic carries the
// DNS mark, which exempts it from that redirect; it is routed through the
// tunnel like everything else.
//
// While the tunnel is down every query gets SERVFAIL at once: there is no
// fallback to a resolver outside the tunnel. Queries are rebuilt, not
// passed on, so nothing but the question and the DNSSEC flags leaves (no
// client-subnet or other EDNS options). Answers are checked against the
// query and kept for their TTL, at most an hour, in a bounded cache.
package dns
