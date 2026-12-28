// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package lanaddr

// On Windows anybody can rename an adapter, its description is translated, and
// VPNs with a tap driver say that they are Ethernet too. But each adapter has
// the ID of its driver's component in the registry, where only administrators
// can write. It starts with the bus of a real device. Of the adapters that
// exist only in software, those of Hyper-V (also for WSL and Docker), of the
// mobile hotspot, VirtualBox and VMware are known. Everything else is not
// offered: "wintun", "tap0901", "zttap300" and the ones of other VPNs.
//
// Windows does not let a socket choose on which interface something comes in.
// By default it drops what comes in on another interface than the one with the
// address (the "strong host" model), but a program or an administrator can
// change that for an interface. So:
//
//   - The answers of a TCP connection must go to a local network. If the best
//     way to the client is through a VPN, or is not known, it is refused.
//   - UDP has no handshake. It is refused while any interface that is not
//     certainly local takes what is meant for another one.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// adapters is the registry's class of network adapters.
const adapters = `SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}`

// KindOf returns what i is, or why it is not offered.
func KindOf(i Interface) (Kind, error) {
	no := func(err error) (Kind, error) { return "", fmt.Errorf("%s: %w: %w", i.Name, ErrNotLocal, err) }
	row := windows.MibIfRow2{InterfaceIndex: uint32(i.Index)}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row); err != nil {
		return no(err)
	}
	if row.TunnelType != 0 {
		return no(fmt.Errorf("it is a tunnel (%d)", row.TunnelType))
	}
	if row.Type != windows.IF_TYPE_ETHERNET_CSMACD && row.Type != windows.IF_TYPE_IEEE80211 {
		return no(fmt.Errorf("its type is %d", row.Type))
	}
	id, err := componentID(row.InterfaceGuid)
	if err != nil {
		return no(err)
	}
	kind, err := kindOfComponent(id)
	if err != nil {
		return no(err)
	}
	return kind, nil
}

// componentID returns the ComponentId of the adapter's driver.
func componentID(guid windows.GUID) (string, error) {
	class, err := registry.OpenKey(registry.LOCAL_MACHINE, adapters, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return "", err
	}
	defer class.Close()
	names, err := class.ReadSubKeyNames(-1)
	if err != nil {
		return "", err
	}
	for _, name := range names {
		k, err := registry.OpenKey(class, name, registry.QUERY_VALUE)
		if err != nil {
			continue // "Properties" is not open to users
		}
		instance, _, err := k.GetStringValue("NetCfgInstanceId")
		if err != nil || !strings.EqualFold(instance, guid.String()) {
			k.Close()
			continue
		}
		id, _, err := k.GetStringValue("ComponentId")
		k.Close()
		return id, err
	}
	return "", errors.New("its driver is not known")
}

// unicastIf is IP_UNICAST_IF and IPV6_UNICAST_IF.
const unicastIf = 31

func listenConfig(i Interface) net.ListenConfig {
	return net.ListenConfig{Control: func(network, _ string, c syscall.RawConn) error {
		level, index := windows.IPPROTO_IPV6, uint32(i.Index)
		if strings.HasSuffix(network, "4") {
			// Only for IPv4 it is in network byte order.
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], index)
			level, index = windows.IPPROTO_IP, binary.NativeEndian.Uint32(b[:])
		}
		var err error
		if cerr := c.Control(func(fd uintptr) {
			err = windows.SetsockoptInt(windows.Handle(fd), level, unicastIf, int(index))
		}); cerr != nil {
			return cerr
		}
		return err
	}}
}

func listenUDP(ctx context.Context, i Interface, ip netip.Addr) (net.PacketConn, error) {
	lc := listenConfig(i)
	return lc.ListenPacket(ctx, udpNetwork(ip), netip.AddrPortFrom(ip, 0).String())
}

func checkClient(_ Interface, ip netip.Addr, kindOf func(Interface) (Kind, error)) error {
	var to windows.Sockaddr
	if ip.Is4() {
		to = &windows.SockaddrInet4{Addr: ip.As4()}
	} else {
		sa := &windows.SockaddrInet6{Addr: ip.As16()}
		if zone := ip.Zone(); zone != "" {
			ifi, err := net.InterfaceByName(zone)
			if err != nil {
				return err
			}
			sa.ZoneId = uint32(ifi.Index)
		}
		to = sa
	}
	var index uint32
	if err := windows.GetBestInterfaceEx(to, &index); err != nil {
		return err
	}
	ifi, err := net.InterfaceByIndex(int(index))
	if err != nil {
		return err
	}
	_, err = kindOf(Interface{Name: ifi.Name, Index: ifi.Index})
	return err
}

func checkUDP(kindOf func(Interface) (Kind, error)) error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagUp == 0 {
			continue
		}
		if _, err := kindOf(Interface{Name: ifi.Name, Index: ifi.Index}); err == nil {
			continue
		}
		for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
			row := windows.MibIpInterfaceRow{Family: family, InterfaceIndex: uint32(ifi.Index)}
			err := windows.GetIpInterfaceEntry(&row)
			if errors.Is(err, windows.ERROR_NOT_FOUND) {
				continue // it does not have this family
			}
			if err != nil {
				return fmt.Errorf("UDP cannot be limited to the local network: %s: %w", ifi.Name, err)
			}
			if row.WeakHostReceive != 0 || row.ForwardingEnabled != 0 {
				return fmt.Errorf("UDP cannot be limited to the local network: %s takes what is meant for other interfaces", ifi.Name)
			}
		}
	}
	return nil
}
