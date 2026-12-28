// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package lanaddr

// The names and drivers that are known on macOS and Windows. They are here so
// that their tests run on every system.

import (
	"fmt"
	"net/netip"
	"strings"
)

// Types of interfaces on macOS, from net/if_types.h.
const (
	iftEther  = 0x6
	iftVLAN   = 0x87
	iftBond   = 0x88
	iftBridge = 0xd1
)

// macNames are the interfaces of macOS with a number after the prefix, and the
// type that the system must give them.
var macNames = []struct {
	prefix string
	ifType int
	kind   Kind
}{
	{"en", iftEther, Physical},
	{"vlan", iftVLAN, Physical},
	{"bond", iftBond, Physical},
	{"bridge", iftBridge, Virtual},
	{"vmnet", iftEther, Virtual},   // VMware
	{"vboxnet", iftEther, Virtual}, // VirtualBox
}

func kindOfMac(name string, ifType int) (Kind, error) {
	prefix := strings.TrimRight(name, "0123456789")
	for _, k := range macNames {
		if prefix == k.prefix && prefix != name && ifType == k.ifType {
			return k.kind, nil
		}
	}
	return "", fmt.Errorf("%s: %w (type %d)", name, ErrNotLocal, ifType)
}

// components are the beginnings of the known IDs of Windows drivers, in lower
// case.
var components = []struct {
	id   string
	kind Kind
}{
	{`pci\`, Physical},
	{`usb\`, Physical},
	{`sd\`, Physical},
	{`pcmcia\`, Physical},
	{`vmbus\`, Physical}, // of this computer, if it is a Hyper-V machine
	{`{5d624f94-8850-40c3-a3fa-a4fd2080baf3}\vwifimp`, Virtual}, // the mobile hotspot
	{`vms_mp`, Virtual}, // Hyper-V
	{`sun_vboxnetadp`, Virtual},
	{`*vmnetadapter`, Virtual},
}

func kindOfComponent(id string) (Kind, error) {
	for _, c := range components {
		if strings.HasPrefix(strings.ToLower(id), c.id) {
			return c.kind, nil
		}
	}
	return "", fmt.Errorf("its driver is %q", id)
}

func udpNetwork(ip netip.Addr) string {
	if ip.Is4() {
		return "udp4"
	}
	return "udp6" // not also IPv4
}
