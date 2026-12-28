// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

// D3: exit node routes for tailscaled with a utun on macOS (no Network Extension).
//
// Three facts about macOS shape this file (measured in the S3 spike, macOS 27.2):
//   - "route add 0/0" fails because the system has a default route already, so
//     the exit node uses two /1 routes per address family instead.
//   - tailscaled binds its own sockets to the physical interface. With the /1
//     routes present the kernel finds no route for them unless there is a
//     default route scoped to that interface (RTF_IFSCOPE), so we add one.
//   - "route" exits 0 on "File exists", and "route delete ... -iface utunN"
//     deletes a route that belongs to another interface. So nothing here trusts
//     its exit code: the routing table decides, and only our routes are deleted.

package osrouter

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"tailscale.com/health"
	"tailscale.com/types/logger"
)

var exitRoutesWarnable = health.Register(&health.Warnable{
	Code:     "macos-exit-node-routes",
	Severity: health.SeverityHigh,
	Title:    "Exit node is not working correctly",
	Text: func(args health.Args) string {
		return "The exit node routes are not in place: " + args[health.ArgError]
	},
})

// rtEntry is one gateway or interface route from the kernel's table.
type rtEntry struct {
	dst     netip.Prefix
	ifIndex int
	gw      netip.Addr // without a zone; invalid if the route has no gateway IP
	scoped  bool       // RTF_IFSCOPE
}

// scopedDefault identifies a default route that we added.
type scopedDefault struct {
	ifName string
	gw     netip.Addr // without a zone
}

// rtOS is what exitRoutes needs from the system; tests replace it.
type rtOS interface {
	table() ([]rtEntry, error)
	route(args ...string) (string, error)
	ifName(index int) string
}

type family struct {
	name  string // route(8)'s flag, without the dash
	all   netip.Prefix
	halfs [2]netip.Prefix
}

var families = [2]family{
	{"inet", netip.MustParsePrefix("0.0.0.0/0"), [2]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}},
	{"inet6", netip.MustParsePrefix("::/0"), [2]netip.Prefix{
		netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}},
}

// exitRoutes keeps the exit node's routes in place while one is in use.
type exitRoutes struct {
	logf    logger.Logf
	health  *health.Tracker // nil-safe
	os      rtOS
	marker  *routeMarker
	tunName string
	watch   bool // follow routing table changes; off in tests

	mu      sync.Mutex
	want    [2]bool // by index into families
	owned   [2]scopedDefault
	problem string
	closed  bool
	monitor *os.File // routing socket; nil until an exit node is first used
	timer   *time.Timer
}

func findRoute(table []rtEntry, match func(rtEntry) bool) (rtEntry, bool) {
	for _, e := range table {
		if match(e) {
			return e, true
		}
	}
	return rtEntry{}, false
}

// ownsRoute reports whether the table's unscoped route for dst uses our tunnel.
func (x *exitRoutes) ownsRoute(dst netip.Prefix) (bool, error) {
	table, err := x.os.table()
	if err != nil {
		return false, err
	}
	_, ok := findRoute(table, func(e rtEntry) bool {
		return e.dst == dst && !e.scoped && x.os.ifName(e.ifIndex) == x.tunName
	})
	return ok, nil
}

// set says for which families traffic should go to an exit node.
func (x *exitRoutes) set(want4, want6 bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return
	}
	x.want = [2]bool{want4, want6}
	if want4 || want6 {
		x.startMonitorLocked()
	}
	x.syncLocked()
}

// close removes everything that set added.
func (x *exitRoutes) close() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return
	}
	x.want = [2]bool{}
	x.syncLocked()
	x.closed = true
	if x.timer != nil {
		x.timer.Stop()
	}
	if x.monitor != nil {
		x.monitor.Close()
	}
	x.marker.close()
}

func (x *exitRoutes) syncLocked() {
	var problems []string
	for i := range families {
		if err := x.syncFamilyLocked(i); err != nil {
			problems = append(problems, families[i].name+": "+err.Error())
		}
	}
	problem := strings.Join(problems, "; ")
	if problem == x.problem {
		return
	}
	x.problem = problem
	if problem == "" {
		x.logf("exit node routes: ok")
		x.health.SetHealthy(exitRoutesWarnable)
	} else {
		x.logf("exit node routes: %s", problem)
		x.health.SetUnhealthy(exitRoutesWarnable, health.Args{health.ArgError: problem})
	}
}

func (x *exitRoutes) syncFamilyLocked(i int) error {
	// The scoped default goes in before the /1 routes and out after them, so
	// tailscaled's own sockets always have a route.
	if !x.want[i] {
		if err := x.removeHalvesLocked(i); err != nil {
			return err
		}
		return x.dropScopedLocked(i, true)
	}
	// If the scoped default fails, still add the /1 routes: losing
	// connectivity (with a warning) is better than leaking past the exit node.
	return errors.Join(x.ensureScopedLocked(i), x.ensureHalvesLocked(i))
}

func (x *exitRoutes) ensureHalvesLocked(i int) error {
	var errs []error
	for _, dst := range families[i].halfs {
		get := func() (rtEntry, bool, error) {
			table, err := x.os.table()
			if err != nil {
				return rtEntry{}, false, err
			}
			e, ok := findRoute(table, func(e rtEntry) bool { return e.dst == dst && !e.scoped })
			return e, ok, nil
		}
		e, ok, err := get()
		if err == nil && !ok {
			out, _ := x.os.route("-q", "-n", "add", "-"+families[i].name, dst.String(), "-iface", x.tunName)
			if e, ok, err = get(); err == nil && !ok {
				err = fmt.Errorf("could not add route %v: %s", dst, strings.TrimSpace(out))
			}
		}
		if err == nil {
			if name := x.os.ifName(e.ifIndex); name != x.tunName {
				err = fmt.Errorf("route %v belongs to %s (another VPN?), so traffic is bypassing the exit node", dst, name)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (x *exitRoutes) removeHalvesLocked(i int) error {
	var errs []error
	for _, dst := range families[i].halfs {
		ours, err := x.ownsRoute(dst)
		if err == nil && ours {
			out, _ := x.os.route("-q", "-n", "delete", "-"+families[i].name, dst.String(), "-iface", x.tunName)
			if ours, err = x.ownsRoute(dst); err == nil && ours {
				err = fmt.Errorf("could not remove route %v: %s", dst, strings.TrimSpace(out))
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (x *exitRoutes) ensureScopedLocked(i int) error {
	f := families[i]
	table, err := x.os.table()
	if err != nil {
		return err
	}
	// The system's default route: the same one netns binds sockets to.
	phys, ok := findRoute(table, func(e rtEntry) bool {
		return e.dst == f.all && !e.scoped && e.gw.IsValid() && x.os.ifName(e.ifIndex) != x.tunName
	})
	if !ok {
		// Offline, or no such address family. A route event re-runs the sync.
		return nil
	}
	want := scopedDefault{x.os.ifName(phys.ifIndex), phys.gw}
	if own := x.owned[i]; own != (scopedDefault{}) && own != want {
		// If the primary interface changed, macOS itself wants a scoped default
		// on the old one, so give the route up instead of deleting it. If only
		// the gateway changed, ours is stale and has to go.
		if err := x.dropScopedLocked(i, own.ifName == want.ifName); err != nil {
			return err
		}
		if table, err = x.os.table(); err != nil {
			return err
		}
	}
	if _, ok := findScoped(x.os, table, f, want.ifName); ok {
		return nil // ours, or already there before us: leave it alone
	}
	// Record it first, so a crash right after adding it still gets cleaned up.
	x.owned[i] = want
	if err := x.marker.save(x.owned); err != nil {
		x.owned[i] = scopedDefault{}
		return fmt.Errorf("could not record the route for %s: %w", want.ifName, err)
	}
	out, _ := x.os.route("-q", "-n", "add", "-"+f.name, "-ifscope", want.ifName, "default", gatewayArg(want))
	if table, err = x.os.table(); err != nil {
		return err
	}
	if _, ok := findScoped(x.os, table, f, want.ifName); !ok {
		x.owned[i] = scopedDefault{}
		x.marker.save(x.owned)
		return fmt.Errorf("could not add a default route for %s, so tailscaled may lose its connection: %s", want.ifName, strings.TrimSpace(out))
	}
	x.logf("exit node routes: added %s default via %v scoped to %s", f.name, want.gw, want.ifName)
	return nil
}

// dropScopedLocked forgets our scoped default and, if remove is set, deletes it.
func (x *exitRoutes) dropScopedLocked(i int, remove bool) error {
	own := x.owned[i]
	if own == (scopedDefault{}) {
		return nil
	}
	if remove {
		if err := removeScoped(x.os, families[i], own); err != nil {
			return err // still owned: the next sync tries again
		}
	}
	x.owned[i] = scopedDefault{}
	return x.marker.save(x.owned)
}

func gatewayArg(d scopedDefault) string {
	if d.gw.Is6() && d.gw.IsLinkLocalUnicast() {
		return d.gw.String() + "%" + d.ifName
	}
	return d.gw.String()
}

func findScoped(sys rtOS, table []rtEntry, f family, ifName string) (rtEntry, bool) {
	return findRoute(table, func(e rtEntry) bool {
		return e.dst == f.all && e.scoped && e.gw.IsValid() && sys.ifName(e.ifIndex) == ifName
	})
}

// removeScoped deletes d if the table still has exactly that route.
func removeScoped(sys rtOS, f family, d scopedDefault) error {
	ours := func() (bool, error) {
		table, err := sys.table()
		if err != nil {
			return false, err
		}
		e, ok := findScoped(sys, table, f, d.ifName)
		return ok && e.gw == d.gw, nil
	}
	ok, err := ours()
	if err != nil || !ok {
		return err
	}
	out, _ := sys.route("-q", "-n", "delete", "-"+f.name, "-ifscope", d.ifName, "default")
	if ok, err = ours(); err == nil && ok {
		err = fmt.Errorf("could not remove the default route for %s: %s", d.ifName, strings.TrimSpace(out))
	}
	return err
}

// startMonitorLocked watches the routing table, so the routes are fixed after
// a network change, or when another VPN frees or takes them. There is no polling.
func (x *exitRoutes) startMonitorLocked() {
	if x.monitor != nil || !x.watch {
		return
	}
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err == nil {
		unix.CloseOnExec(fd)
		err = unix.SetNonblock(fd, true) // so that Close unblocks Read
	}
	if err != nil {
		x.logf("exit node routes: cannot watch for network changes: %v", err)
		return
	}
	f := os.NewFile(uintptr(fd), "route-socket")
	x.monitor = f
	go func() {
		buf := make([]byte, 2<<10)
		for {
			if _, err := f.Read(buf); err != nil {
				if errors.Is(err, unix.ENOBUFS) {
					x.scheduleSync() // messages were dropped, so look at the table
					continue
				}
				if !errors.Is(err, os.ErrClosed) {
					x.logf("exit node routes: stopped watching for network changes: %v", err)
				}
				return
			}
			x.scheduleSync()
		}
	}()
}

// scheduleSync runs a sync soon, at most one at a time. Our own changes cause
// one more sync, which changes nothing. After a failure it waits longer,
// because a failed "route add" also sends a message.
func (x *exitRoutes) scheduleSync() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed || x.timer != nil {
		return
	}
	delay := 500 * time.Millisecond
	if x.problem != "" {
		delay = 5 * time.Second
	}
	x.timer = time.AfterFunc(delay, func() {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.timer = nil
		if !x.closed {
			x.syncLocked()
		}
	})
}

// routeMarker remembers our scoped defaults across a crash. They belong to the
// physical interface, so unlike the /1 routes they outlive the utun. It is
// locked while in use, so cleaning up never touches a running daemon's routes.
// /var/run is emptied at boot, and so is the routing table.
type routeMarker struct {
	path string
	f    *os.File
}

const exitRoutesMarkerPath = "/var/run/tailsocks-exit-routes"

var errMarkerInUse = errors.New("another tailscaled is managing the exit node routes")

func (m *routeMarker) open() error {
	if m.f != nil {
		return nil
	}
	f, err := os.OpenFile(m.path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return errMarkerInUse
		}
		return err
	}
	m.f = f
	return nil
}

func (m *routeMarker) save(owned [2]scopedDefault) error {
	if err := m.open(); err != nil {
		return err
	}
	var b strings.Builder
	for i, d := range owned {
		if d != (scopedDefault{}) {
			fmt.Fprintf(&b, "%s %s %s\n", families[i].name, d.ifName, d.gw)
		}
	}
	if err := m.f.Truncate(0); err != nil {
		return err
	}
	_, err := m.f.WriteAt([]byte(b.String()), 0)
	return err
}

func (m *routeMarker) close() {
	if m.f != nil {
		m.f.Close() // also releases the lock
		m.f = nil
	}
}

// cleanUpExitRoutes removes the scoped defaults of a tailscaled that crashed.
// It runs at every start, also of unprivileged userspace instances, which
// cannot open the marker and have nothing to clean up.
func cleanUpExitRoutes(logf logger.Logf, sys rtOS, path string) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return
	}
	m := &routeMarker{path: path}
	if err == nil && len(data) > 0 {
		err = m.open()
	}
	if err != nil {
		logf("exit node routes: not cleaning up: %v", err)
		return
	}
	defer m.close()
	var left [2]scopedDefault
	for line := range strings.Lines(string(data)) {
		var name, ifName, gwStr string
		if _, err := fmt.Sscan(line, &name, &ifName, &gwStr); err != nil {
			logf("exit node routes: ignoring bad record %q", line)
			continue
		}
		gw, err := netip.ParseAddr(gwStr)
		if err != nil {
			logf("exit node routes: ignoring bad record %q", line)
			continue
		}
		for i, f := range families {
			if f.name != name {
				continue
			}
			d := scopedDefault{ifName, gw}
			if err := removeScoped(sys, f, d); err != nil {
				logf("exit node routes: cleaning up after a crash: %v", err)
				left[i] = d
			} else {
				logf("exit node routes: cleaned up the %s default for %s after a crash", name, ifName)
			}
		}
	}
	if m.f != nil {
		if err := m.save(left); err != nil {
			logf("exit node routes: %v", err)
		}
	}
}

// darwinRT is the real rtOS.
type darwinRT struct{}

func (darwinRT) route(args ...string) (string, error) {
	out, err := cmd(append([]string{"route"}, args...)...).CombinedOutput()
	return string(out), err
}

func (darwinRT) ifName(index int) string {
	ifc, err := net.InterfaceByIndex(index)
	if err != nil {
		return fmt.Sprintf("interface #%d", index)
	}
	return ifc.Name
}

func (darwinRT) table() (ret []rtEntry, err error) {
	defer func() {
		// ParseRIB has panicked on odd messages before (tailscale/tailscale#14201).
		if r := recover(); r != nil {
			ret, err = nil, fmt.Errorf("parsing the routing table: %v", r)
		}
	}()
	rib, err := route.FetchRIB(unix.AF_UNSPEC, unix.NET_RT_DUMP2, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := route.ParseRIB(unix.NET_RT_IFLIST2, rib)
	if err != nil {
		return nil, err
	}
	for _, msg := range msgs {
		rm, ok := msg.(*route.RouteMessage)
		if !ok || len(rm.Addrs) <= unix.RTAX_NETMASK || rm.Flags&unix.RTF_HOST != 0 {
			continue
		}
		dst, ok := routePrefix(rm.Addrs[unix.RTAX_DST], rm.Addrs[unix.RTAX_NETMASK])
		if !ok {
			continue
		}
		e := rtEntry{dst: dst, ifIndex: rm.Index, scoped: rm.Flags&unix.RTF_IFSCOPE != 0}
		if rm.Flags&unix.RTF_GATEWAY != 0 {
			e.gw = routeIP(rm.Addrs[unix.RTAX_GATEWAY])
		}
		ret = append(ret, e)
	}
	return ret, nil
}

func routeIP(a route.Addr) netip.Addr {
	switch a := a.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(a.IP)
	case *route.Inet6Addr:
		return netip.AddrFrom16(a.IP)
	}
	return netip.Addr{}
}

func routePrefix(dst, mask route.Addr) (netip.Prefix, bool) {
	ip, m := routeIP(dst), routeIP(mask)
	if !ip.IsValid() || !m.IsValid() || ip.BitLen() != m.BitLen() {
		return netip.Prefix{}, false
	}
	ones, bits := net.IPMask(m.AsSlice()).Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(ip, ones).Masked(), true
}
