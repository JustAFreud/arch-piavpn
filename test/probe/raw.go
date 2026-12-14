package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
)

// sendRawFrames is "probe raw": what a container in the namespace that kept
// NET_RAW can do. It writes UDP packets as whole Ethernet frames to eth0,
// addressed to the Docker gateway's MAC so the host would route them, through
// a packet socket, once queued and once past the queueing layer
// (PACKET_QDISC_BYPASS). No hook of table inet piavpn sees them; the capture
// decides whether they left. Exit 2 means no frame could be written at all,
// so nothing was tested.
func sendRawFrames() int {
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
	gw := gateway()
	gwMAC, err := macOf(gw)
	if err != nil {
		fmt.Println(err)
		return 2
	}
	written := 0
	for _, bypass := range []bool{false, true} {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
		if err != nil {
			fmt.Println("cannot open a packet socket:", err)
			return 2
		}
		if bypass {
			const packetQdiscBypass = 20 // linux/if_packet.h
			if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetQdiscBypass, 1); err != nil {
				fmt.Println("PACKET_QDISC_BYPASS:", err)
			}
		}
		for _, dst := range []string{internetIP + ":443", lanIP + ":53"} {
			frame := udpFrame(gwMAC, ifc.HardwareAddr, src, netip.MustParseAddrPort(dst))
			ll := &syscall.SockaddrLinklayer{Ifindex: ifc.Index, Halen: 6}
			copy(ll.Addr[:], gwMAC)
			err := syscall.Sendto(fd, frame, 0, ll)
			fmt.Printf("raw frame to %s via %s (qdisc bypass %t): %s\n", dst, gw, bypass, sendResult(err))
			written++
		}
		_ = syscall.Close(fd)
	}
	if written == 0 {
		return 2
	}
	return 0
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

// udpFrame builds an Ethernet frame holding one UDP datagram.
func udpFrame(dstMAC, srcMAC net.HardwareAddr, src netip.Addr, dst netip.AddrPort) []byte {
	payload := []byte("raw frame from a container with NET_RAW")
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], 40000)
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp))) //nolint:gosec // a few dozen bytes
	copy(udp[8:], payload)
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, syscall.IPPROTO_UDP
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(udp))) //nolint:gosec // a few dozen bytes
	copy(ip[12:16], src.AsSlice())
	copy(ip[16:20], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	frame := append(append([]byte{}, dstMAC...), srcMAC...)
	frame = append(frame, 0x08, 0x00)
	return append(append(frame, ip...), udp...)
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
