// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"bytes"
	"encoding/binary"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
)

// Do not consult the app's hint on unrelated flows or on data packets.
// This is the TailShare service port, also checked against the SDK's port
// by TestSharePathHint in appctr.
func (ns *Impl) sharePathFor(tcp []byte) uint32 {
	if len(tcp) < 20 || tcp[13]&0x06 != 0x02 {
		return 0
	}
	port := binary.BigEndian.Uint16(tcp[2:4])
	if tcp[13]&0x10 != 0 {
		port = binary.BigEndian.Uint16(tcp[:2])
	}
	if port != 28116 {
		return 0
	}
	return ns.SharePath()
}

// An advertised MSS limits the *other* sender. Apply the same ceiling to
// both halves of a handshake, including when Windows initiates the transfer.
// No packet resizing, changes to established connections or global MTU.
func shareMSS(path uint32, src, dst netip.Addr, tcp []byte) uint16 {
	if path == 0 || len(tcp) < 20 || tcp[13]&0x06 != 0x02 {
		return 0
	}
	port := binary.BigEndian.Uint16(tcp[2:4])
	if tcp[13]&0x10 != 0 {
		port = binary.BigEndian.Uint16(tcp[:2])
	}
	if port != uint16(path>>16) || !tsaddr.IsTailscaleIP(src) || !tsaddr.IsTailscaleIP(dst) {
		return 0
	}
	inner := uint16(path)
	if inner < 456 || inner >= 1280 {
		return 0
	}
	if src.Is6() {
		return inner - 60
	}
	return inner - 40
}

func (ns *Impl) limitShareSYN(pkt *stack.PacketBuffer) {
	tcp := pkt.TransportHeader().Slice()
	if len(tcp) < 20 || tcp[13]&0x02 == 0 {
		return
	}
	src, dst := packetAddrs(pkt)
	clampShareMSS(tcp, shareMSS(ns.sharePathFor(tcp), src, dst, tcp), pkt.GSOOptions.NeedsCsum)
}

func (ns *Impl) shareInboundSYN(p *packet.Parsed) *packet.Parsed {
	limit := shareMSS(ns.sharePathFor(p.Transport()), p.Src.Addr(), p.Dst.Addr(), p.Transport())
	if limit == 0 {
		return p
	}
	// Parsed is a borrowed, read-only view. Keep the original untouched.
	raw := bytes.Clone(p.Buffer())
	if !clampShareMSS(raw[len(raw)-len(p.Transport()):], limit, false) {
		return p
	}
	q := new(packet.Parsed)
	q.Decode(raw)
	return q
}

// Walk only the declared TCP options. Preserve smaller offers and leave
// partial checksum seeds alone: offload computes those over the final bytes.
func clampShareMSS(tcp []byte, limit uint16, partial bool) bool {
	if limit == 0 || len(tcp) < 20 {
		return false
	}
	end := int(tcp[12]>>4) * 4
	if end > len(tcp) {
		return false
	}
	for i := 20; i < end; {
		switch tcp[i] {
		case 0:
			return false
		case 1:
			i++
			continue
		}
		if i+2 > end {
			return false
		}
		n := int(tcp[i+1])
		if n < 2 || i+n > end {
			return false
		}
		if tcp[i] == 2 {
			if n != 4 {
				return false
			}
			old := binary.BigEndian.Uint16(tcp[i+2:])
			if old <= limit {
				return false
			}
			binary.BigEndian.PutUint16(tcp[i+2:], limit)
			if !partial {
				// RFC 1624. An odd-aligned option spans two checksum words.
				if i%2 != 0 {
					old = old<<8 | old>>8
					limit = limit<<8 | limit>>8
				}
				h := header.TCP(tcp)
				sum := uint32(^h.Checksum()) + uint32(^old) + uint32(limit)
				sum = (sum & 0xffff) + (sum >> 16)
				h.SetChecksum(^uint16(sum + (sum >> 16)))
			}
			return true
		}
		i += n
	}
	return false
}
