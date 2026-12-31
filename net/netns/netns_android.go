// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build android

package netns

import (
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
)

var (
	androidProtectFuncMu sync.Mutex
	androidProtectFunc   func(fd int) error

	androidBindToNetworkFuncMu sync.Mutex
	androidBindToNetworkFunc   func(fd int) error
)

// TailsocksBypassMark is the SO_MARK value tailscaled sets on every socket it
// opens itself when it runs as root (TailSocks Root Mode, --tun=tailscale0).
//
// The TailSocks app installs the policy rule
//
//	ip rule add fwmark 0x0/0x2020000 iif lo lookup 52 priority 200
//
// (and the same with -6). Locally generated packets whose mark has neither
// bit 25 (this constant) nor bit 17 (Android's protectedFromVpn) set consult
// the daemon's route table 52 first: peer /32s, accepted subnet routes and,
// with an exit node, "default dev tailscale0". tailscaled's own marked
// WireGuard/DERP/control packets skip that rule and fall through to netd's
// rules for the physical network, which is what keeps an exit node from
// turning into a routing loop.
//
// Bit 25 is outside Android's Fwmark layout (netd uses bits 0-20) and distinct
// from TailSocks' own MARK bit 24 (0x1000000); the low 16 bits are zero so
// netd's "fwmark 0x0/0xffff lookup <default network>" rule still matches. It
// is deliberately not tsconst.LinuxBypassMarkNum (0x80000), which is netd's
// permission bit 19.
//
// This value MUST stay equal to BYPASS_MARK in the app's RootUtils.kt, and
// the log lines in useBypassMark MUST stay stable: the app greps the root
// daemon log for the success line before it installs the pref-200 rule.
const TailsocksBypassMark = 0x2000000

// androidProtectedFromVpnMark is bit 17 of netd's fwmark, the bit
// VpnService.protect() sets on an app's socket. Android routes a socket
// carrying it by the physical network instead of whatever VpnService currently
// holds the tunnel.
//
// The root daemon has no VpnService to protect it, so it sets the bit itself.
// Without it another VPN app on the phone swallows tailscaled's own control,
// DERP and WireGuard connections: measured on an APatch phone with a v2ray
// client running, which sniffed the control proxy's hostname out of our
// connection, tried to carry it through its own relay, could not resolve that
// relay because its queue was full of our retries, and took the whole device's
// networking down with it.
//
// Setting it also keeps those packets out of table 52 — the pref-200 rule's
// mask covers this bit as well — so it is not a second mechanism, it is the
// same one Android already uses for every VPN client.
const androidProtectedFromVpnMark = 0x20000

// socketMark is what actually goes on the daemon's sockets.
//
// TS_VPN_BYPASS=0 drops the protect bit, which is the opposite choice: the
// daemon's own connections then ride whatever VpnService holds the tunnel.
// Some people want exactly that — a control plane reachable only through
// another client's proxy — at the cost of double encapsulation and a loop
// whenever that client needs this tunnel to work.
// vpnBypassOverride holds a runtime override for TS_VPN_BYPASS (0=env, 1=on, 2=off).
var vpnBypassOverride atomic.Int32

// SetVPNBypass overrides TS_VPN_BYPASS at runtime without restarting tailscaled.
func SetVPNBypass(enabled bool) {
	if enabled {
		vpnBypassOverride.Store(1)
	} else {
		vpnBypassOverride.Store(2)
	}
}

func socketMark() int {
	switch vpnBypassOverride.Load() {
	case 1:
		return TailsocksBypassMark | androidProtectedFromVpnMark
	case 2:
		return TailsocksBypassMark
	}
	if v := strings.TrimSpace(strings.ToLower(os.Getenv("TS_VPN_BYPASS"))); v == "0" || v == "false" || v == "off" || v == "no" {
		return TailsocksBypassMark
	}
	return TailsocksBypassMark | androidProtectedFromVpnMark
}

// bypassMarkOnce runs the root-only SO_MARK probe exactly once and caches
// whether tailscaled sockets carry TailsocksBypassMark.
var bypassMarkOnce struct {
	sync.Once
	ok bool
}

// useBypassMark reports whether SO_MARK TailsocksBypassMark can be set on this
// process' sockets. The probe runs once and only as root (SO_MARK needs
// CAP_NET_ADMIN; the non-root VpnService build relies on the JNI protect/bind
// hooks below instead) and logs its outcome exactly once, through logf when the
// first caller provides one and through the standard logger otherwise.
func useBypassMark(logf logger.Logf) bool {
	bypassMarkOnce.Do(func() {
		if os.Getuid() != 0 {
			return
		}
		if logf == nil {
			logf = log.Printf
		}
		if err := probeBypassMark(); err != nil {
			logf("netns: SO_MARK unavailable (%v); exit nodes will not be routed in Root Mode", err)
			return
		}
		bypassMarkOnce.ok = true
		logf("netns: SO_MARK %#x set on tailscaled sockets (root bypass)", TailsocksBypassMark)
	})
	return bypassMarkOnce.ok
}

// socketMarkWorks is useBypassMark with the standard logger. It keeps the
// zero-argument name that the platform-shared TestSocketMarkWorks expects.
func socketMarkWorks() bool {
	return useBypassMark(nil)
}

// probeBypassMark opens a throwaway UDP socket and tries to set the bypass
// mark on it.
func probeBypassMark() error {
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1})
	if err != nil {
		return fmt.Errorf("probe socket: %w", err)
	}
	defer c.Close()
	rc, err := c.SyscallConn()
	if err != nil {
		return fmt.Errorf("probe socket: %w", err)
	}
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		sockErr = setBypassMark(int(fd))
	}); err != nil {
		return fmt.Errorf("RawConn.Control: %w", err)
	}
	return sockErr
}

// setBypassMark sets TailsocksBypassMark as fd's SO_MARK.
func setBypassMark(fd int) error {
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, socketMark()); err != nil {
		return fmt.Errorf("setting SO_MARK bypass: %w", err)
	}
	return nil
}

// UseSocketMark reports whether SO_MARK is in use. The VpnService (non-root)
// build never uses it; in TailSocks Root Mode it is in use once the probe in
// useBypassMark has succeeded.
func UseSocketMark() bool {
	return socketMarkWorks()
}

// SetAndroidProtectFunc register a func that Android provides that JNI calls into
// https://developer.android.com/reference/android/net/VpnService#protect(int)
// which is documented as:
//
// "Protect a socket from VPN connections. After protecting, data sent
// through this socket will go directly to the underlying network, so
// its traffic will not be forwarded through the VPN. This method is
// useful if some connections need to be kept outside of VPN. For
// example, a VPN tunnel should protect itself if its destination is
// covered by VPN routes. Otherwise its outgoing packets will be sent
// back to the VPN interface and cause an infinite loop. This method
// will fail if the application is not prepared or is revoked."
//
// A nil func disables the use the hook.
//
// This indirection is necessary because this is the supported, stable
// interface to use on Android, and doing the sockopts to set the
// fwmark return errors on Android. The actual implementation of
// VpnService.protect ends up doing an IPC to another process on
// Android, asking for the fwmark to be set.
func SetAndroidProtectFunc(f func(fd int) error) {
	androidProtectFuncMu.Lock()
	defer androidProtectFuncMu.Unlock()
	androidProtectFunc = f
}

// SetAndroidBindToNetworkFunc registers a func provided by Android that binds
// the socket FD to the currently selected underlying network.
func SetAndroidBindToNetworkFunc(f func(fd int) error) {
	androidBindToNetworkFuncMu.Lock()
	defer androidBindToNetworkFuncMu.Unlock()
	androidBindToNetworkFunc = f
}

func control(logf logger.Logf, _ *netmon.Monitor) func(network, address string, c syscall.RawConn) error {
	// Probe (and log) once, with the first caller's logger, before any
	// socket goes through controlC.
	useBypassMark(logf)
	return controlC
}

// controlC marks c as necessary to dial in a separate network namespace.
//
// It's intentionally the same signature as net.Dialer.Control
// and net.ListenConfig.Control.
func controlC(network, address string, c syscall.RawConn) error {
	var sockErr error

	err := c.Control(func(fd uintptr) {
		fdInt := int(fd)

		// TailSocks Root Mode: mark the socket so the app's pref-200 rule
		// keeps it out of the daemon's table 52 (see TailsocksBypassMark).
		if socketMarkWorks() {
			if err := setBypassMark(fdInt); err != nil {
				sockErr = err
				return
			}
		}

		// Protect from VPN loops
		androidProtectFuncMu.Lock()
		pf := androidProtectFunc
		androidProtectFuncMu.Unlock()
		if pf != nil {
			if err := pf(fdInt); err != nil {
				sockErr = err
				return
			}
		}

		if disableAndroidBindToActiveNetwork.Load() {
			return
		}

		androidBindToNetworkFuncMu.Lock()
		bf := androidBindToNetworkFunc
		androidBindToNetworkFuncMu.Unlock()
		if bf != nil {
			if err := bf(fdInt); err != nil {
				sockErr = err
				return
			}
		}
	})

	if err != nil {
		return fmt.Errorf("RawConn.Control on %T: %w", c, err)
	}
	return sockErr
}
