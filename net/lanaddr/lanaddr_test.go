// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package lanaddr

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func iface(name string, index int, addrs ...string) Interface {
	i := Interface{Name: name, Index: index, Up: true}
	for _, a := range addrs {
		i.Addrs = append(i.Addrs, netip.MustParsePrefix(a))
	}
	return i
}

func at(name, addr string) Address { return Address{name, netip.MustParseAddr(addr)} }

func TestCheckAddr(t *testing.T) {
	for addr, ok := range map[string]bool{
		"192.168.1.5": true, "10.0.0.1": true, "172.17.0.1": true, "fd12:3456::1": true,
		"0.0.0.0": false, "::": false,
		"127.0.0.1": false, "127.5.5.5": false, "::1": false,
		"100.64.0.1": false, "100.127.255.254": false, "fd7a:115c:a1e0::1": false,
		"::ffff:192.168.1.5": false, "::ffff:127.0.0.1": false,
		"169.254.1.1": false, "fe80::1": false, "fe80::1%en0": false, "fd12::1%en0": false,
		"8.8.8.8": false, "172.32.0.1": false, "2001:db8::1": false,
		"224.0.0.251": false, "255.255.255.255": false,
	} {
		if err := CheckAddr(netip.MustParseAddr(addr)); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if CheckAddr(netip.Addr{}) == nil {
		t.Error("no address is taken as one")
	}
}

func TestFind(t *testing.T) {
	ifaces := []Interface{
		iface("lo0", 1, "127.0.0.1/8", "10.9.9.9/32"),
		iface("en0", 4, "192.168.1.5/24", "fd12::5/64", "10.7.7.7/24"),
		iface("utun3", 9, "10.7.7.7/32", "100.64.0.1/32"),
		iface("en1", 5, "192.168.2.5/24"),
	}
	ifaces[0].Loopback = true
	ifaces[3].Up = false
	for a, ok := range map[Address]bool{
		at("en0", "192.168.1.5"):     true,
		at("en0", "fd12::5"):         true,
		at("en0", "192.168.1.6"):     false, // nobody has it
		at("en7", "192.168.1.5"):     false, // moved to another interface
		at("en0", "10.7.7.7"):        false, // a VPN has it as well
		at("utun3", "100.64.0.1"):    false,
		at("en1", "192.168.2.5"):     false, // off
		at("lo0", "10.9.9.9"):        false, // only this computer
		at("en0", "0.0.0.0"):         false,
		at("", "192.168.1.5"):        false,
		{"en0", netip.Addr{}}:        false,
		at("lo0", "127.0.0.1"):       false,
		at("en0", "fd12::5%en0"):     false,
		at("EN0", "192.168.1.5"):     false,
		at("en0 ", "192.168.1.5"):    false,
		at("en0", "::ffff:c0a8:105"): false,
	} {
		i, err := Find(ifaces, a)
		if (err == nil) != ok || ok && i.Index != 4 {
			t.Errorf("%v: %v, %v", a, i.Name, err)
		}
	}
}

func TestOffers(t *testing.T) {
	ifaces := []Interface{
		iface("bridge100", 7, "192.168.64.1/24"),
		iface("utun3", 9, "10.8.0.2/24"), // a private address, but of a VPN
		iface("en0", 4, "fd12::5/64", "192.168.1.5/24", "169.254.3.3/16", "203.0.113.4/24"),
		iface("odd0", 8, "10.99.0.2/24"),
	}
	kindOf := func(i Interface) (Kind, error) {
		switch i.Name {
		case "en0":
			return Physical, nil
		case "bridge100":
			return Virtual, nil
		}
		return "", ErrNotLocal
	}
	want := []Offer{
		{at("en0", "192.168.1.5"), Physical},
		{at("en0", "fd12::5"), Physical},
		{at("bridge100", "192.168.64.1"), Virtual},
	}
	if got := Offers(ifaces, kindOf); !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}

func TestOwnsAndHas(t *testing.T) {
	ifaces := []Interface{iface("en0", 4, "192.168.1.5/24", "fd12::5/64"), iface("utun3", 9, "100.64.0.1/32", "10.1.1.1/31")}
	for ip, want := range map[string]struct{ owns, has bool }{
		"192.168.1.5":        {true, true},
		"::ffff:192.168.1.5": {true, true},
		"fd12::5":            {true, true},
		"fd12::5%en0":        {true, true},
		"100.64.0.1":         {true, true},
		"127.0.0.1":          {true, false},
		"127.9.9.9":          {true, false},
		"::1":                {true, false},
		"::ffff:127.0.0.1":   {true, false},
		"0.0.0.0":            {true, false},
		"0.1.2.3":            {true, false},
		"::":                 {true, false},
		"224.0.0.251":        {true, false},
		"ff02::fb":           {true, false},
		"ff02::1%en0":        {true, false},
		"255.255.255.255":    {true, false},
		"192.168.1.255":      {true, false},
		"192.168.1.0":        {true, false},
		"192.168.1.6":        {},
		"192.168.2.255":      {},
		"10.1.1.0":           {}, // a /31 has no broadcast
		"fd12::6":            {},
		"8.8.8.8":            {},
	} {
		addr := netip.MustParseAddr(ip)
		if got := Owns(ifaces, addr); got != want.owns {
			t.Errorf("Owns(%s) = %v", ip, got)
		}
		if got := Has(ifaces, addr); got != want.has {
			t.Errorf("Has(%s) = %v", ip, got)
		}
	}
}

// What a tailscaled on this computer passes on comes from one of its
// addresses. The other ones are the control.
func TestCheckClient(t *testing.T) {
	en0 := iface("en0", 4, "192.168.1.5/24", "fd12::5/64")
	ifaces := []Interface{en0, iface("utun3", 9, "100.64.0.1/32", "10.8.0.2/24")}
	for ip, ok := range map[string]bool{
		"192.168.1.5": false, "::ffff:192.168.1.5": false, "fd12::5": false, "10.8.0.2": false,
		"127.0.0.1": false, "::1": false, "::ffff:127.0.0.1": false, "100.64.0.1": false,
		"100.64.0.9": false, "fd7a:115c:a1e0::9": false, "::ffff:100.64.0.9": false, "0.0.0.0": false,
	} {
		if err := CheckClient(ifaces, en0, netip.MustParseAddr(ip), alwaysPhysical); (err == nil) != ok {
			t.Errorf("%s: %v", ip, err)
		}
	}
	if checkClient(en0, netip.MustParseAddr("192.168.1.9"), alwaysPhysical) != nil {
		t.Skip("the rest depends on this computer's routes")
	}
	for _, ip := range []string{"192.168.1.9", "::ffff:192.168.1.9", "fd12::9", "10.20.0.9"} {
		if err := CheckClient(ifaces, en0, netip.MustParseAddr(ip), alwaysPhysical); err != nil {
			t.Errorf("%s: %v", ip, err)
		}
	}
}

func alwaysPhysical(Interface) (Kind, error) { return Physical, nil }

func TestKindOfMac(t *testing.T) {
	for name, want := range map[string]Kind{"en0": Physical, "en17": Physical} {
		if k, err := kindOfMac(name, iftEther); k != want || err != nil {
			t.Errorf("%s: %v, %v", name, k, err)
		}
	}
	if k, err := kindOfMac("bridge100", iftBridge); k != Virtual || err != nil {
		t.Errorf("bridge100: %v, %v", k, err)
	}
	for _, name := range []string{"utun3", "ipsec0", "ppp0", "tap0", "feth1234", "awdl0", "llw0", "ap1", "anpi0", "nan0", "pdp_ip0", "en", "xen0", "bridge0", ""} {
		if k, err := kindOfMac(name, iftEther); !errors.Is(err, ErrNotLocal) || k != "" {
			t.Errorf("%s is offered: %v, %v", name, k, err)
		}
	}
	if _, err := kindOfMac("en0", 1); err == nil { // the type of a tunnel
		t.Error("a tunnel called en0 is offered")
	}
}

func TestKindOfComponent(t *testing.T) {
	for id, want := range map[string]Kind{
		`PCI\VEN_8086&DEV_15F3`: Physical, `usb\vid_0bda&pid_8153`: Physical,
		`VMBUS\{f8615163-df3e-46c5-913f-f2d2f965ed0e}`: Physical,
		`vms_mp`: Virtual, `sun_VBoxNetAdp`: Virtual, `*VMnetAdapter8`: Virtual,
		`{5d624f94-8850-40c3-a3fa-a4fd2080baf3}\vwifimp_wfd`: Virtual,
	} {
		if k, err := kindOfComponent(id); k != want || err != nil {
			t.Errorf("%s: %v, %v", id, k, err)
		}
	}
	for _, id := range []string{"wintun", "WireGuard", "tap0901", `root\tap0901`, "zttap300", "ovpn-dco", "pangpd", "vpnva64-6", "ms_ndiswanip", "", "pci"} {
		if k, err := kindOfComponent(id); err == nil {
			t.Errorf("%q is offered as %v", id, k)
		}
	}
}

func TestKindInSysfs(t *testing.T) {
	root := t.TempDir()
	add := func(name, frames, devType string, files ...string) {
		t.Helper()
		dir := filepath.Join(root, name)
		uevent := "INTERFACE=" + name + "\n"
		if devType != "" {
			uevent = "DEVTYPE=" + devType + "\n" + uevent
		}
		for file, text := range map[string]string{"type": frames + "\n", "uevent": uevent} {
			if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600)); err != nil {
				t.Fatal(err)
			}
		}
		for _, file := range files {
			if err := os.WriteFile(filepath.Join(dir, file), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("eth0", "1", "", "device")
	add("wlan0", "1", "wlan", "device")
	add("docker0", "1", "bridge", "lower_veth1")
	add("veth1", "1", "")
	add("virbr0", "1", "bridge")
	add("eth0.5", "1", "vlan", "lower_eth0")
	add("br0.5", "1", "vlan", "lower_virbr0")
	add("bond0", "1", "bond", "lower_eth0")
	add("vboxnet0", "1", "")
	add("vmnet8", "1", "")
	for name, want := range map[string]Kind{
		"eth0": Physical, "wlan0": Physical, "docker0": Virtual, "virbr0": Virtual, "eth0.5": Physical,
		"br0.5": Virtual, "bond0": Physical, "vboxnet0": Virtual, "vmnet8": Virtual,
	} {
		if k, err := kindInSysfs(root, name, 0); k != want || err != nil {
			t.Errorf("%s: %v, %v", name, k, err)
		}
	}

	add("tailscale0", "65534", "", "tun_flags")
	add("wt0", "65534", "wireguard")
	add("eth7", "65534", "wireguard") // a VPN that is called like a card
	add("eth8", "1", "", "tun_flags") // and one with a tap device
	add("ppp0", "512", "ppp")
	add("ztabc", "1", "", "tun_flags")
	add("vmnet9", "1", "", "tun_flags")
	add("wwan0", "1", "wwan", "device")
	add("vxlan1", "1", "vxlan")
	add("br1", "1", "bridge", "lower_vxlan1")
	add("br2", "1", "bridge", "lower_gone")
	add("eth8.5", "1", "vlan", "lower_eth8")
	add("empty.5", "1", "vlan")
	add("loop.5", "1", "vlan", "lower_loop.5")
	add("bond1", "1", "bond", "lower_eth0", "lower_eth8")
	add("macvlan0", "1", "macvlan")
	for _, name := range []string{"tailscale0", "wt0", "eth7", "eth8", "ppp0", "ztabc", "vmnet9", "wwan0", "vxlan1",
		"br1", "br2", "eth8.5", "empty.5", "loop.5", "bond1", "macvlan0", "veth1", "gone", "", "..", "../x"} {
		if k, err := kindInSysfs(root, name, 0); !errors.Is(err, ErrNotLocal) {
			t.Errorf("%q is offered as %v: %v", name, k, err)
		}
	}
}

// Read and KindOf work on this computer, and a tunnel is never offered.
func TestThisComputer(t *testing.T) {
	ifaces, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(ifaces, func(i Interface) bool { return i.Loopback }) {
		t.Error("there is no loopback interface")
	}
	for _, o := range Offers(ifaces, KindOf) {
		for _, vpn := range []string{"utun", "tun", "tailscale", "wt", "wg"} {
			if strings.HasPrefix(o.Interface, vpn) {
				t.Errorf("%v is offered", o)
			}
		}
		if err := CheckAddr(o.Addr); err != nil {
			t.Errorf("%v is offered: %v", o, err)
		}
	}
}
