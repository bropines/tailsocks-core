// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package socks5

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"tailscale.com/types/logger"
)

// TailSocks: whose datagrams a UDP association takes.
//
// The password is asked for on the TCP connection alone. The datagrams then
// come to a port of their own, with nothing in them that says whose they are.
// Upstream takes them from anyone and answers whoever sent the last one, so
// another app, a device on the LAN or a peer that found the port could send
// through the proxy without the password and get the client's answers.
//
// Now they must come:
//   - from the IP address of the client's TCP connection, as RFC 1928 requires
//     (section 7);
//   - where Server.UDPSender is set, from the same device of the tailnet, or
//     from this device: netstack hands over both from a loopback address;
//   - from one port. It is the one the client announced, if it did. Otherwise
//     it is that of the first request. RFC 1928 allows this (section 4).
//
// What is left: an app on the client's own device that finds the port before
// a client that announced none has sent anything can take its place. The
// client's datagrams are then dropped.

// udpSender is whose datagrams an association takes. Only the goroutine that
// reads them uses it.
type udpSender struct {
	client netip.AddrPort // of the TCP connection
	port   uint16         // announced by the client, or 0
	sender netip.AddrPort // of the first request, or zero before it

	drops    int // since lastDrop
	lastDrop time.Time
}

// newUDPSender returns the rules for the client whose TCP connection is from
// remote to local and which announced the address of its datagrams. Clients
// that do not know it send zeros, as they should. Some send the address they
// want to reach — or, on loopback, the proxy's own address and port (as seen
// in AdGuard DnsLibs#288) — so the port counts only with no IP address or the
// client's own, and never when it matches local.
func newUDPSender(remote, local net.Addr, announced socksAddr) (udpSender, error) {
	client, err := addrPortOf(remote)
	if err != nil {
		return udpSender{}, fmt.Errorf("udp associate: the client's address: %w", err)
	}
	s := udpSender{client: client}
	if ip, err := netip.ParseAddr(announced.addr); err == nil {
		ip = ip.Unmap()
		if proxy, err := addrPortOf(local); err == nil &&
			ip == proxy.Addr().WithZone("") && announced.port == proxy.Port() {
			return s, nil
		}
		if ip.IsUnspecified() || ip == client.Addr().WithZone("") {
			s.port = announced.port
		}
	}
	return s, nil
}

// check returns the address addr stands for, and why a datagram from there is
// not taken, or "". allowed is Server.UDPSender.
func (s *udpSender) check(addr net.Addr, allowed func(client, sender netip.AddrPort) bool) (from netip.AddrPort, why string) {
	from, err := addrPortOf(addr)
	switch {
	case err != nil:
		return from, "its address cannot be read"
	case from.Addr() != s.client.Addr():
		return from, "not the client's IP address"
	case s.sender.IsValid() && from != s.sender:
		return from, "not the port the client uses"
	case !s.sender.IsValid() && s.port != 0 && from.Port() != s.port:
		return from, "not the port the client announced"
	case allowed != nil && !allowed(s.client, from):
		return from, "not the client's device"
	}
	return from, ""
}

// dropped logs the first datagram that is dropped, and then at most one a
// minute with how many there were.
func (s *udpSender) dropped(logf logger.Logf, addr net.Addr, why string) {
	s.drops++
	if now := time.Now(); s.lastDrop.IsZero() || now.Sub(s.lastDrop) >= time.Minute {
		logf("udp associate: dropped %d datagram(s), the last from %v: %s", s.drops, addr, why)
		s.drops, s.lastDrop = 0, now
	}
}

func addrPortOf(a net.Addr) (netip.AddrPort, error) {
	if a == nil {
		return netip.AddrPort{}, net.ErrClosed
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}
