// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package exitallow reads the list of networks that TailSocks's exit node kill
// switch (net/tsdial/exit_guard.go) lets be dialed directly.
package exitallow

import (
	"fmt"
	"net/netip"
	"strings"
)

// Parse parses a comma-separated list of networks in CIDR form. A single
// address stands for itself. One bad entry makes the whole list an error, and
// so does a list that leaves nothing of an address family to protect. The
// empty list is valid.
func Parse(list string) ([]netip.Prefix, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	var out []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	for s := range strings.SplitSeq(list, ",") {
		p, err := parseOne(strings.TrimSpace(s))
		if err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, all := range []netip.Prefix{
		netip.PrefixFrom(netip.IPv4Unspecified(), 0),
		netip.PrefixFrom(netip.IPv6Unspecified(), 0),
	} {
		if covered(out, all) {
			return nil, fmt.Errorf("these networks together are all of %v, so the kill switch would protect nothing there", all)
		}
	}
	return out, nil
}

func parseOne(s string) (p netip.Prefix, err error) {
	if s == "" {
		return p, fmt.Errorf("an entry of the list is empty")
	}
	if strings.Contains(s, "/") {
		p, err = netip.ParsePrefix(s)
	} else {
		var ip netip.Addr
		if ip, err = netip.ParseAddr(s); err == nil {
			if ip.Zone() != "" { // PrefixFrom would drop it
				return p, fmt.Errorf("%q has a zone, leave it out", s)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
	}
	switch {
	case err != nil:
		return p, fmt.Errorf("%q is not a network like 192.0.2.0/24", s)
	case p.Addr().Is4In6():
		return p, fmt.Errorf("%q is an IPv4 address in IPv6 form, write it as IPv4", s)
	case p != p.Masked():
		// Not guessed: the larger network may not be what was meant.
		return p, fmt.Errorf("%q is not the start of a network, did you mean %v?", s, p.Masked())
	}
	return p, nil
}

// covered reports whether nets together contain all of p.
func covered(nets []netip.Prefix, p netip.Prefix) bool {
	inside := false // one of nets is a part of p
	for _, n := range nets {
		if n.Addr().BitLen() != p.Addr().BitLen() || !n.Overlaps(p) {
			continue
		}
		if n.Bits() <= p.Bits() {
			return true
		}
		inside = true
	}
	if !inside {
		return false
	}
	low, high := halves(p)
	return covered(nets, low) && covered(nets, high)
}

// halves splits p, which must not be a single address.
func halves(p netip.Prefix) (low, high netip.Prefix) {
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	ip, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(p.Addr(), p.Bits()+1), netip.PrefixFrom(ip, p.Bits()+1)
}
