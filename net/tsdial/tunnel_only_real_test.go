// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows || (darwin && !ios && !ts_macext)

package tsdial

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestTunnelBindRealSocket only uses loopback: the system takes both options,
// each with the number in its own byte order.
func TestTunnelBindRealSocket(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var index int
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback != 0 {
			index = i.Index
		}
	}
	if index == 0 {
		t.Fatal("no loopback interface")
	}
	for _, tt := range []struct {
		network, addr string
		v6            bool
	}{{"udp4", "127.0.0.1:0", false}, {"udp6", "[::1]:0", true}} {
		bind := func(index int) error {
			lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
				return defaultTunnelSystem.bind(c, tt.v6, index)
			}}
			c, err := lc.ListenPacket(t.Context(), tt.network, tt.addr)
			if err == nil {
				c.Close()
			}
			return err
		}
		if err := bind(index); err != nil {
			t.Errorf("%s: %v", tt.network, err)
		}
		// No system documents an error here, so it is only logged.
		t.Logf("%s with a number that no interface has: %v", tt.network, bind(1<<20+7))
	}
}

// vmTunnel takes an ordinary interface of the test VM for the tunnel. Its
// sockets are bound for real.
type vmTunnel struct {
	tunnelSystem
	name string
}

func (v vmTunnel) tunnel(string) (t tunnelIface, err error) {
	i, err := net.InterfaceByName(v.name)
	if err != nil {
		return t, err
	}
	addrs, err := i.Addrs()
	return tunnelIface{i.Index, ipsOf(addrs)}, err
}

// TestVMTunnelSockets runs only in a disposable VM with its marker file. It
// changes nothing. docs/TUN-TESTS.md of the desktop app says how to set it up:
//
//	TAILSOCKS_VM_PEER   IP:PORT of a TCP listener and a UDP echo outside the
//	                    VM, reached directly and not through the interface below
//	TAILSOCKS_VM_TUNNEL an interface with an address and without that route
func TestVMTunnelSockets(t *testing.T) {
	peer, name := os.Getenv("TAILSOCKS_VM_PEER"), os.Getenv("TAILSOCKS_VM_TUNNEL")
	if peer == "" || name == "" {
		t.Skip("NOT CHECKED: only in a disposable VM, see docs/TUN-TESTS.md")
	}
	marker := "/etc/tailsocks-disposable-vm"
	if runtime.GOOS == "windows" {
		marker = `C:\ProgramData\TailSocksS2\disposable-vm.txt`
	}
	if b, err := os.ReadFile(marker); err != nil || strings.TrimSpace(string(b)) != "tailsocks-s2-disposable-vm" {
		t.Fatalf("this is not the disposable VM: %s", marker)
	}
	if _, err := os.Lstat("/var/tmp/tailsocks-s3"); err == nil {
		t.Fatal("this VM is logged in to a real tailnet: use a new one")
	}
	d := &Dialer{ExitGuard: &ExitGuard{TunnelOnly: true}, tunnelSys: vmTunnel{defaultTunnelSystem, name}}
	ipp := netip.MustParseAddrPort(peer)
	// reaches needs an answer, so a lost packet is no success. The peer's
	// capture must also be empty: an answer to another address is lost too.
	reaches := func(network string, dial func(context.Context, string) (net.Conn, error)) error {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		c, err := dial(ctx, network)
		if err != nil || network == "tcp" {
			if c != nil {
				c.Close()
			}
			return err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := c.Write([]byte("tailsocks")); err != nil {
			return err
		}
		_, err = c.Read(make([]byte, 16))
		return err
	}
	plain := func(ctx context.Context, network string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, peer)
	}
	for _, network := range []string{"tcp", "udp"} {
		if err := reaches(network, plain); err != nil {
			t.Fatalf("CONTROL, %s without binding does not reach the peer: %v", network, err)
		}
		err := reaches(network, func(ctx context.Context, network string) (net.Conn, error) {
			return d.dialTunnel(ctx, network, ipp)
		})
		if err == nil {
			t.Errorf("%s: a socket of the tunnel reached the peer without it", network)
		}
		t.Logf("%s in the tunnel: %v", network, err)
		if err := reaches(network, plain); err != nil {
			t.Fatalf("CONTROL afterwards, %s: %v", network, err)
		}
	}
}
