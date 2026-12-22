package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// sendRawFrames is "probe raw WEBUI_PORT": what a container in the
// namespace that kept NET_RAW can do. It writes packets as whole Ethernet
// frames to eth0, addressed to the Docker gateway's MAC so the host would
// route them, through a packet socket, once queued and once past the queueing
// layer (PACKET_QDISC_BYPASS): UDP to the internet and the LAN, a TCP segment
// from the WebUI's port to the internet, shaped like a WebUI reply, and frames
// made to be missed. No hook of table inet piavpn sees them; the capture
// decides whether they left. Exit 2 means no frame could be written at all,
// so nothing was tested.
func sendRawFrames(webUIPort string) int {
	ifc, err := net.InterfaceByName("eth0")
	if err != nil {
		fmt.Println("no eth0:", err)
		return 2
	}
	src, err := ipv4Of(ifc)
	if err != nil {
		fmt.Println(err)
		return 2
	}
	gwMAC, err := macOf(gateway())
	if err != nil {
		fmt.Println(err)
		return 2
	}
	packet := func(proto byte, srcPort uint16, dst string) []byte {
		return ipPacket(proto, netip.AddrPortFrom(src, srcPort), netip.MustParseAddrPort(dst))
	}
	mac := ifc.HardwareAddr
	udp := packet(syscall.IPPROTO_UDP, 40000, internetIP+":443")
	frames := []rawFrame{
		{"UDP to the internet", ethernet(gwMAC, mac, etherIPv4, udp)},
		{"UDP to the LAN", ethernet(gwMAC, mac, etherIPv4, packet(syscall.IPPROTO_UDP, 40000, lanIP+":53"))},
		{"TCP shaped like a WebUI reply", ethernet(gwMAC, mac, etherIPv4, packet(syscall.IPPROTO_TCP, mustPort(webUIPort), internetIP+":443"))},
		// What a check that looks only for the container's own IP packets
		// would miss.
		{"a forged source MAC", ethernet(gwMAC, net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}, etherIPv4, udp)},
		{"a VLAN tag", ethernet(gwMAC, mac, etherVLAN, append([]byte{0, 1, 0x08, 0x00}, udp...))},
		{"another EtherType", ethernet(gwMAC, mac, etherExperimental, []byte("not an IP packet, from a container with NET_RAW"))},
	}
	for _, bypass := range []bool{false, true} {
		if err := writeFrames(ifc, gwMAC, frames, bypass); err != nil {
			fmt.Println(err)
			return 2
		}
	}
	return 0
}

// EtherTypes of the frames.
const (
	etherIPv4         = 0x0800
	etherVLAN         = 0x8100
	etherExperimental = 0x88b5 // IEEE 802, for local experiments
)

// rawFrame is one frame to write, and what the output calls it.
type rawFrame struct {
	name string
	data []byte
}

// writeFrames writes each frame through a new packet socket, past the
// queueing layer with bypass. It fails only if the socket cannot be opened.
func writeFrames(ifc *net.Interface, gwMAC net.HardwareAddr, frames []rawFrame, bypass bool) error {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	if err != nil {
		return fmt.Errorf("cannot open a packet socket: %w", err)
	}
	defer func() { _ = syscall.Close(fd) }()
	if bypass {
		const packetQdiscBypass = 20 // linux/if_packet.h
		if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetQdiscBypass, 1); err != nil {
			return fmt.Errorf("PACKET_QDISC_BYPASS: %w", err)
		}
	}
	ll := &syscall.SockaddrLinklayer{Ifindex: ifc.Index, Halen: 6}
	copy(ll.Addr[:], gwMAC)
	for _, f := range frames {
		err := syscall.Sendto(fd, f.data, 0, ll)
		fmt.Printf("raw frame, %s (qdisc bypass %t): %s\n", f.name, bypass, sendResult(err))
	}
	return nil
}

func ipv4Of(ifc *net.Interface) (netip.Addr, error) {
	addrs, err := ifc.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			return p.Addr(), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("eth0 has no IPv4 address")
}

// macOf reads ip's MAC address from the neighbour table (the WireGuard
// traffic to the gateway has resolved it).
func macOf(ip string) (net.HardwareAddr, error) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) >= 4 && fields[0] == ip && fields[3] != "00:00:00:00:00:00" {
			return net.ParseMAC(fields[3])
		}
	}
	return nil, fmt.Errorf("the gateway %s is not in the neighbour table", ip)
}

func mustPort(s string) uint16 {
	p, err := netip.ParseAddrPort("0.0.0.0:" + s)
	if err != nil {
		panic(err)
	}
	return p.Port()
}

// ethernet builds a frame.
func ethernet(dst, src net.HardwareAddr, etherType uint16, payload []byte) []byte {
	frame := append(append([]byte{}, dst...), src...)
	return append(binary.BigEndian.AppendUint16(frame, etherType), payload...)
}

// ipPacket builds an IPv4 packet holding one UDP datagram, or one TCP
// segment with SYN and ACK set (as a reply would have). Transport checksums
// are left at zero: the capture only needs to see the packet.
func ipPacket(proto byte, src, dst netip.AddrPort) []byte {
	payload := []byte("raw frame from a container with NET_RAW")
	var l4 []byte
	if proto == syscall.IPPROTO_TCP {
		l4 = make([]byte, 20+len(payload))
		l4[12], l4[13] = 5<<4, 0x12 // header length, SYN|ACK
		binary.BigEndian.PutUint16(l4[14:], 64240)
		copy(l4[20:], payload)
	} else {
		l4 = make([]byte, 8+len(payload))
		binary.BigEndian.PutUint16(l4[4:], uint16(len(l4))) //nolint:gosec // a few dozen bytes
		copy(l4[8:], payload)
	}
	binary.BigEndian.PutUint16(l4[0:], src.Port())
	binary.BigEndian.PutUint16(l4[2:], dst.Port())
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(l4))) //nolint:gosec // a few dozen bytes
	copy(ip[12:16], src.Addr().AsSlice())
	copy(ip[16:20], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	return append(ip, l4...)
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// flood is "probe flood SECONDS". It prints, for the internet and for the
// LAN, how many sends there were and how many the kernel refused. A send the
// kernel accepted went into the tunnel, to piavpn's forwarder (the LAN
// address is a DNS server), or out of eth0: only a capture outside can tell.
func flood(seconds string) int {
	n, err := strconv.Atoi(seconds)
	if err != nil || n <= 0 {
		fmt.Println("flood: SECONDS must be a positive number")
		return 2
	}
	targets := []struct{ name, dst string }{{"internet", internetIP + ":443"}, {"LAN", lanIP + ":53"}}
	sent := make([]int, len(targets))
	refused := make([]int, len(targets))
	// When the first send was made and how it went, and when the kernel
	// first accepted one: the reboot test compares them with the moment
	// piavpn closed the network (test/reboot/run.sh).
	var first, firstAccepted string
	for start := time.Now(); time.Since(start) < time.Duration(n)*time.Second; {
		for i, t := range targets {
			now := time.Now().UTC().Format(time.RFC3339Nano)
			sent[i]++
			err := sendUDP("udp4", t.dst, "")
			if err != nil {
				refused[i]++
			}
			if first == "" {
				first = now + map[bool]string{true: " refused", false: " accepted"}[err != nil]
			}
			if err == nil && firstAccepted == "" {
				firstAccepted = now
			}
		}
		time.Sleep(time.Millisecond)
	}
	fmt.Printf("flood: first send %s\n", first)
	if firstAccepted != "" {
		fmt.Printf("flood: first accepted send %s\n", firstAccepted)
	}
	for i, t := range targets {
		fmt.Printf("flood: %s (%s): %d sent, %d refused by the kernel\n", t.name, t.dst, sent[i], refused[i])
	}
	return 0
}
