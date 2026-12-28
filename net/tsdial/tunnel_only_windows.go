// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/tsconst"
)

func init() { defaultTunnelSystem = windowsTunnel{} }

type windowsTunnel struct{}

func (windowsTunnel) own() ([]netip.Addr, error) { return ownAddresses() }

// tunnel finds our adapter by its fixed GUID, as the TUN service does for its
// filters. Its name could be changed or taken by another adapter.
func (windowsTunnel) tunnel(string) (t tunnelIface, err error) {
	guid, err := windows.GUIDFromString(tsconst.OwnWintunGUID)
	if err != nil {
		return t, err
	}
	luid, err := winipcfg.LUIDFromGUID(&guid)
	if err != nil {
		return t, err
	}
	iface, err := luid.Interface()
	if err != nil {
		return t, err
	}
	if iface.OperStatus != winipcfg.IfOperStatusUp {
		return t, errors.New("the adapter is not up")
	}
	t.index = int(iface.InterfaceIndex)
	rows, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil {
		return t, err
	}
	for i := range rows {
		// An address that is still being checked cannot be bound.
		if rows[i].InterfaceLUID == luid && rows[i].DadState == winipcfg.DadStatePreferred {
			t.addrs = append(t.addrs, rows[i].Address.Addr().Unmap().WithZone(""))
		}
	}
	checked := map[winipcfg.AddressFamily]bool{}
	for _, a := range t.addrs {
		family := winipcfg.AddressFamily(windows.AF_INET)
		if a.Is6() {
			family = windows.AF_INET6
		}
		if checked[family] {
			continue
		}
		checked[family] = true
		row, err := luid.IPInterface(family)
		if err != nil {
			return t, fmt.Errorf("its settings cannot be read: %w", err)
		}
		// With weak host sends, our source address could leave through any
		// adapter. They are off by default, and tailscaled does not turn them on.
		// If they are turned on after the connection is made, nothing notices.
		if row.WeakHostSend {
			return t, errors.New(`"weakhostsend" is enabled for the adapter, so Windows may send its traffic through another one; disable it with netsh`)
		}
	}
	return t, nil
}

// unicastIF is IP_UNICAST_IF and IPV6_UNICAST_IF. Microsoft says that they
// choose the interface for sending, not that they forbid the others (NOT
// CONFIRMED). What keeps the socket in the tunnel is its source address:
// with strong host sends Windows uses only that interface's routes.
const unicastIF = 31

func (windowsTunnel) bind(c syscall.RawConn, v6 bool, index int) error {
	level, value := windows.IPPROTO_IPV6, index
	if !v6 {
		// Only IPv4 wants the number in network byte order. Windows on every
		// processor that Go supports is little-endian.
		level, value = windows.IPPROTO_IP, int(bits.ReverseBytes32(uint32(index)))
	}
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = windows.SetsockoptInt(windows.Handle(fd), level, unicastIF, value)
	}); cerr != nil {
		return cerr
	}
	return err
}
