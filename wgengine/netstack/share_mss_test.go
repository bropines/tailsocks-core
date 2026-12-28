// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/net/packet"
)

func TestShareMSS(t *testing.T) {
	const path = 28116<<16 | 1160
	for _, tc := range []struct {
		ip    string
		port  uint16
		flags byte
		want  uint16
	}{
		{"100.64.1.1", 28116, 2, 1120}, {"100.64.1.1", 28116, 18, 1120}, {"fd7a:115c:a1e0::1", 28116, 2, 1100}, {"fd7a:115c:a1e0::1", 28116, 18, 1100},
		{"192.168.1.1", 28116, 2, 0}, {"100.64.1.1", 443, 2, 0}, {"100.64.1.1", 28116, 16, 0},
	} {
		ip := netip.MustParseAddr(tc.ip)
		for _, off := range []int{20, 21} {
			b := make([]byte, 28)
			b[12], b[13], b[20] = 7<<4, tc.flags, 1
			if tc.flags == 18 {
				binary.BigEndian.PutUint16(b, tc.port)
			} else {
				binary.BigEndian.PutUint16(b[2:], tc.port)
			}
			copy(b[off:], []byte{2, 4, 0x05, 0xb4})
			binary.BigEndian.PutUint16(b[16:], ^checksum.Checksum(b, 1234))
			limit := shareMSS(path, ip, ip.Next(), b)
			if limit != tc.want || shareMSS(0, ip, ip.Next(), b) != 0 {
				t.Fatal(tc, limit)
			}
			if clampShareMSS(b, limit, false) != (limit != 0) || checksum.Checksum(b, 1234) != 65535 {
				t.Fatal(tc, off)
			}
			if clampShareMSS(b, 1461, false) {
				t.Fatal("raised MSS")
			}
			if limit != 0 && binary.BigEndian.Uint16(b[off+2:]) != limit {
				t.Fatal("wrong MSS")
			}
		}
	}
}
func TestSharePartialAndMalformed(t *testing.T) {
	b := make([]byte, 24)
	b[12] = 6 << 4
	b[16] = 32
	for _, opt := range [][]byte{{0}, {2, 3, 7}, {2, 7}, {3, 0}, {1, 1, 1, 2}} {
		copy(b[20:], opt)
		if clampShareMSS(b, 1120, false) {
			t.Fatal(opt)
		}
	}
	copy(b[20:], []byte{2, 4, 5, 0})
	if !clampShareMSS(b, 1120, true) || b[16] != 32 || b[17] != 0 {
		t.Fatal("partial seed")
	}
}

func TestShareHandshakePacketViews(t *testing.T) {
	var path atomic.Uint32
	ns := &Impl{SharePath: path.Load}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 44})
	defer pkt.DecRef()
	tcp := header.TCP(pkt.TransportHeader().Push(24))
	tcp.Encode(&header.TCPFields{SrcPort: 34567, DstPort: 28116, DataOffset: 24, Flags: header.TCPFlagSyn})
	copy(tcp[20:], []byte{2, 4, 0x04, 0xd8})
	ip := header.IPv4(pkt.NetworkHeader().Push(20))
	ip.Encode(&header.IPv4Fields{TotalLength: 44, TTL: 64, Protocol: uint8(header.TCPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4([4]byte{100, 64, 1, 1}), DstAddr: tcpip.AddrFrom4([4]byte{100, 64, 1, 2})})
	ip.SetChecksum(^ip.CalculateChecksum())
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.TransportProtocolNumber = header.TCPProtocolNumber
	var in packet.Parsed
	in.Decode(append(append([]byte(nil), ip...), tcp...))
	path.Store(28116<<16 | 1160)
	limited := ns.shareInboundSYN(&in)
	if limited == &in || binary.BigEndian.Uint16(limited.Transport()[22:]) != 1120 || binary.BigEndian.Uint16(in.Transport()[22:]) != 1240 {
		t.Fatal("wrong inbound copy")
	}
	ns.limitShareSYN(pkt)
	if binary.BigEndian.Uint16(tcp[22:]) != 1120 {
		t.Fatal("outbound SYN not limited")
	}
	path.Store(0)
	if ns.shareInboundSYN(&in) != &in {
		t.Fatal("stale cap after returning to normal network")
	}
}
