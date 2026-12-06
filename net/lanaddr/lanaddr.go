// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package lanaddr says at which addresses of this computer TailSocks may open
// a proxy to the local network, and opens sockets that only that network
// reaches. (TailSocks Desktop)
//
// An address is offered only if it is certain that its interface belongs to a
// local network: Ethernet, Wi-Fi, or a bridge, hotspot or virtual switch. A
// VPN's interface never is, and neither is one that is not known. How that is
// recognised is in the file of each system. The address must also be a private
// one: one that is public can be reached from the internet, and one from
// Tailscale's ranges is some VPN's.
//
// The daemon decides with this package, and the layer only shows what the
// daemon would accept.
package lanaddr

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"tailscale.com/net/tsaddr"
)

// Address is what the user chooses: an address, and the interface that it must
// be on. Both stay the same or nothing is open.
type Address struct {
	Interface string     `json:"interface"`
	Addr      netip.Addr `json:"address"`
}

func (a Address) String() string { return fmt.Sprintf("%v (%s)", a.Addr, a.Interface) }

// Kind says what an interface of a local network is.
type Kind string

const (
	Physical Kind = "physical" // Ethernet or Wi-Fi
	Virtual  Kind = "virtual"  // a bridge, hotspot, or a network of virtual machines or containers
)

// ErrNotLocal is wrapped by the errors about an interface or an address that
// is certainly not of a local network, or is not known.
var ErrNotLocal = errors.New("not certainly an interface of a local network")

// Interface is one of this computer's network interfaces.
type Interface struct {
	Name     string
	Index    int
	Up       bool
	Loopback bool
	Addrs    []netip.Prefix // without zones; IPv4 is never inside IPv6
}

// Read returns all interfaces. If one cannot be read, that is an error: it may
// have an address that is asked for next.
func Read() ([]Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(ifaces))
	for _, ifi := range ifaces {
		addrs, err := ifi.Addrs()
		if err != nil {
			return nil, fmt.Errorf("the addresses of %s: %w", ifi.Name, err)
		}
		i := Interface{
			Name: ifi.Name, Index: ifi.Index,
			Up:       ifi.Flags&net.FlagUp != 0,
			Loopback: ifi.Flags&net.FlagLoopback != 0,
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				return nil, fmt.Errorf("an address of %s is a %T", ifi.Name, a)
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				return nil, fmt.Errorf("an address of %s cannot be read", ifi.Name)
			}
			ip = ip.Unmap()
			bits, _ := n.Mask.Size()
			if ip.Is4() && len(n.Mask) == net.IPv6len {
				bits -= 96
			}
			i.Addrs = append(i.Addrs, netip.PrefixFrom(ip, bits))
		}
		out = append(out, i)
	}
	return out, nil
}

// CheckAddr returns why ip can never be opened, on any interface, or nil.
func CheckAddr(ip netip.Addr) error {
	switch {
	case !ip.IsValid() || ip.Zone() != "" || ip.Is4In6():
		return errors.New("this is not a plain IPv4 or IPv6 address")
	case ip.IsUnspecified():
		return errors.New("this stands for all addresses, also those of VPNs")
	case ip.IsLoopback():
		return errors.New("only this computer itself has this address")
	case IsTailnet(ip):
		return errors.New("addresses like this one belong to Tailscale or another VPN")
	case !ip.IsPrivate():
		return errors.New("this is not an address of a local network: only private IPv4 addresses, and IPv6 addresses from fc00::/7, can be opened")
	}
	return nil
}

// IsTailnet reports whether ip is in one of the ranges for tailnets, which
// other VPNs use as well: 100.64.0.0/10 and fd7a:115c:a1e0::/48.
func IsTailnet(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	return tsaddr.CGNATRange().Contains(ip) || tsaddr.TailscaleULARange().Contains(ip)
}

// Find returns the interface with a. It is an error if the address is not
// there, or on another interface, also only in addition: then it is not
// certain which network would reach it.
func Find(ifaces []Interface, a Address) (Interface, error) {
	if err := CheckAddr(a.Addr); err != nil {
		return Interface{}, err
	}
	var on []Interface
	for _, i := range ifaces {
		if slices.ContainsFunc(i.Addrs, func(p netip.Prefix) bool { return p.Addr() == a.Addr }) {
			on = append(on, i)
		}
	}
	switch {
	case len(on) == 0:
		return Interface{}, fmt.Errorf("this computer does not have the address %v now", a.Addr)
	case len(on) > 1:
		return Interface{}, fmt.Errorf("the address %v is on %d interfaces now", a.Addr, len(on))
	case on[0].Name != a.Interface:
		return Interface{}, fmt.Errorf("the address %v is on %s now, not on %s", a.Addr, on[0].Name, a.Interface)
	case !on[0].Up:
		return Interface{}, fmt.Errorf("%s is off now", a.Interface)
	case on[0].Loopback:
		return Interface{}, fmt.Errorf("%s: %w", a.Interface, ErrNotLocal)
	}
	return on[0], nil
}

// Offer is an address that can be opened now.
type Offer struct {
	Address
	Kind Kind
}

// Offers returns what can be opened now. kindOf is KindOf, except in tests.
// Interfaces for which it returns an error are left out.
func Offers(ifaces []Interface, kindOf func(Interface) (Kind, error)) []Offer {
	var out []Offer
	for _, i := range ifaces {
		var kind Kind
		for _, p := range i.Addrs {
			a := Address{i.Name, p.Addr()}
			if _, err := Find(ifaces, a); err != nil {
				continue
			}
			if kind == "" {
				var err error
				if kind, err = kindOf(i); err != nil {
					break
				}
			}
			out = append(out, Offer{a, kind})
		}
	}
	slices.SortFunc(out, func(a, b Offer) int {
		if a.Kind != b.Kind {
			return strings.Compare(string(a.Kind), string(b.Kind)) // physical first
		}
		if a.Interface != b.Interface {
			return strings.Compare(a.Interface, b.Interface)
		}
		return a.Addr.Compare(b.Addr) // IPv4 first
	})
	return out
}

// Owns reports whether ip leads to this computer itself: it is one of its
// addresses, loopback, unspecified, or one that its own programs also get,
// which are multicast and broadcast ones.
func Owns(ifaces []Interface, ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || ip.Is4() && ip.As4()[0] == 0 {
		return true
	}
	for _, i := range ifaces {
		for _, p := range i.Addrs {
			if p.Addr() == ip {
				return true
			}
			// Also the first address of the network: it once was the
			// broadcast address, and some systems still take it as one.
			if p.IsValid() && p.Addr().Is4() && p.Bits() < 31 && p.Contains(ip) &&
				(ip == p.Masked().Addr() || ip == lastOf(p)) {
				return true
			}
		}
	}
	return false
}

// Has reports whether ip is an address of one of the interfaces.
func Has(ifaces []Interface, ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	return slices.ContainsFunc(ifaces, func(i Interface) bool {
		return slices.ContainsFunc(i.Addrs, func(p netip.Prefix) bool { return p.Addr() == ip })
	})
}

// lastOf returns the last address of an IPv4 network.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for bit := p.Bits(); bit < 32; bit++ {
		b[bit/8] |= 0x80 >> (bit % 8)
	}
	return netip.AddrFrom4(b)
}
