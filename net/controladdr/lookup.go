// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package controladdr

// The step after the last address: the TUN service can ask the DNS of the
// current network, outside the tunnel, if its owner allowed that. It decides
// all of it, also which name: it gets only the profile, and takes the name
// from the profile's record. What it finds is a candidate like the last
// address, and only the server that has the remembered key may be there.
// Without a record there is nothing to ask for.
//
// Only an Attempt gets candidates, of either kind: one request for the
// server's key, or one Noise connection. Both check a key. Nothing else that
// connects to the same name does, such as the answer to a ping of the server,
// so that gets only the ordinary lookups. One Attempt may look the name up
// several times at once, for its ports, and all of these get the same answer.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"tailscale.com/types/key"
	"tailscale.com/util/testenv"
)

const (
	// foundFor is how long what was found may be tried. A login needs it at
	// least twice, for the key and for the connection, and the service does
	// not ask again soon. It is only in memory, and never in a cache of
	// lookups.
	foundFor = 2 * time.Minute
	// failureFor is how long a failure with the last address lets the next
	// Attempt ask. It is counted from the end of the failed one to the start
	// of the next, and control clients wait for 45 seconds at most between
	// two (30, and half of it more).
	failureFor = 90 * time.Second
)

// LookupFunc asks the service for the profile's control server. url is what
// the service has looked up.
type LookupFunc func(ctx context.Context, profile string) (url string, ips []netip.Addr, err error)

type lookups struct {
	state func() (on, ready bool)
	ask   LookupFunc
}

var lookup atomic.Pointer[lookups]

// EnableLookup turns this step on. state says whether the owner allows the
// lookup, and whether the service would do one now. Both are in the status
// that Blocked has read last, so state asks nobody, and Candidate keeps it
// new. While the first is false, all is as if this step did not exist, with
// no request more. While the second is, the service is not asked for a lookup.
// cmd/tailscaled calls it with Enable.
func EnableLookup(state func() (on, ready bool), ask LookupFunc) {
	if ask == nil {
		lookup.Store(nil)
		return
	}
	lookup.Store(&lookups{state, ask})
}

// lookupState is the part of a Store for this step. Store.mu guards it.
type lookupState struct {
	profile  string       // whose folder has the record
	failedAt time.Time    // when the last address did not lead to the server
	found    []netip.Addr // what the network's DNS said
	foundAt  time.Time
	fromDNS  []netip.Addr // the same, but it stays when found is no longer tried
	changes  int          // counts the calls of beginAnew
	problem  string       // the last one that was logged

	asking     chan struct{}      // holds one value while the service is asked
	stopAsking context.CancelFunc // ends that, or nil
}

// beginAnew makes what earlier Attempts have seen, and what those that still
// run will see, count no more. It ends the question to the service, which
// then ends its lookup. s.mu must be held.
func (s *Store) beginAnew() {
	s.changes++
	s.failedAt, s.found = time.Time{}, nil
	if s.stopAsking != nil {
		s.stopAsking()
	}
}

// NetworkChanged is called when the computer may be in another network, or
// has slept. The last address must fail there before its DNS is asked.
func (s *Store) NetworkChanged() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beginAnew()
}

// recordIs is called with the path of the record. s.mu must be held.
func (s *Store) recordIs(path string) { s.profile = filepath.Base(filepath.Dir(path)) }

// since reports whether at is less than d ago. The monotonic clock decides. It
// may stop while the computer sleeps, so the wall clock can end it earlier.
func since(at time.Time, d time.Duration) bool {
	now := time.Now()
	age := now.Sub(at)
	return !at.IsZero() && age >= 0 && age < d && now.Round(0).Sub(at.Round(0)) < d
}

// fresh returns what may still be tried. s.mu must be held.
func (s *Store) fresh() []netip.Addr {
	if !since(s.foundAt, foundFor) {
		return nil
	}
	return s.found
}

// What an Attempt got.
type source int

const (
	nothing source = iota
	lastAddress
	networkDNS
)

// Attempt is one request for the server's key, or one Noise connection. A nil
// one, of a nil Store, does nothing.
type Attempt struct {
	s       *Store
	changes int  // s.changes when it began
	may     bool // the last address had failed a short time before it began
	ctx     context.Context

	choosing chan struct{} // holds one value while a lookup chooses
	from     source        // guarded by s.mu, like the next two
	given    []netip.Addr  // only from networkDNS
	last     record        // when it got its first answer
}

type attemptKey struct{}

// Try begins an Attempt. It asks nobody.
func (s *Store) Try() *Attempt {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return &Attempt{
		s: s, changes: s.changes, choosing: make(chan struct{}, 1), ctx: context.Background(),
		may: since(s.failedAt, failureFor) && len(s.fresh()) == 0,
	}
}

// MayAsk reports whether the service may be asked, which takes time. Call it
// before Context, and right after Ready. If it is false, this Attempt never
// asks, so without more time it needs none.
func (a *Attempt) MayAsk() bool {
	if a == nil {
		return false
	}
	if lookupFn := lookup.Load(); a.may {
		a.may = false
		if lookupFn != nil {
			on, ready := lookupFn.state()
			a.may = on && ready
		}
	}
	return a.may
}

// Context returns the context for the Attempt's connections. With it, and
// until ctx ends, their lookups get candidates. net/http goes on with a
// connection after its request has ended, so ctx counts and not the context
// that the lookup has.
func (a *Attempt) Context(ctx context.Context) context.Context {
	if a == nil {
		return ctx
	}
	a.ctx = ctx
	return context.WithValue(ctx, attemptKey{}, a)
}

// ended is false without an Attempt.
func (a *Attempt) ended() bool { return a != nil && a.ctx.Err() != nil }

// Candidates is asked for host, with the context of the lookup, once every
// ordinary lookup has failed. It returns nothing outside an Attempt.
func (s *Store) Candidates(ctx context.Context, host string) []netip.Addr {
	a, _ := ctx.Value(attemptKey{}).(*Attempt)
	if s == nil || a == nil || a.s != s || lower(host) != s.host {
		return nil
	}
	select {
	case a.choosing <- struct{}{}:
		defer func() { <-a.choosing }()
	case <-a.ctx.Done():
	}
	if a.ended() {
		return nil
	}
	s.mu.Lock()
	from := a.from
	s.mu.Unlock()
	switch from {
	case networkDNS:
		if !Blocked() {
			return nil
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.last != a.last || a.ended() {
			return nil // forgotten meanwhile, or it has ended
		}
		return slices.Clone(a.given)
	case nothing:
		if ips := a.network(); len(ips) > 0 {
			return ips
		}
	}
	// Exactly what it would be without this step.
	ip, ok := s.candidate(host, a)
	if !ok {
		return nil
	}
	return []netip.Addr{ip}
}

// network returns what the network's DNS says, if it may be asked or was a
// short time ago. If not, the last address is next. a.choosing must be held.
func (a *Attempt) network() []netip.Addr {
	s, lookupFn := a.s, lookup.Load()
	s.mu.Lock()
	r, found, old := s.last, slices.Clone(s.fresh()), s.changes != a.changes
	s.mu.Unlock()
	if lookupFn == nil || old || !r.valid(s.url) || len(found) == 0 && !a.may {
		return nil
	}
	allowed := func() bool {
		on, ready := lookupFn.state()
		return on && (ready || len(found) > 0)
	}
	// The second time it is new.
	if !allowed() || !Blocked() || !allowed() {
		return nil
	}
	if len(found) == 0 {
		found = a.ask(lookupFn, r)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(found) == 0 || s.last != r || s.changes != a.changes || a.ended() {
		return nil // something has changed meanwhile, or it has ended
	}
	s.offered = true
	a.from, a.given, a.last = networkDNS, found, r
	s.logf("controladdr: the last address of the control server does not work; trying what the network's DNS says: %v", found)
	return slices.Clone(found)
}

// ask asks the service. Another Attempt that comes meanwhile waits, and then
// uses what this one has found. Each question needs a failure of its own.
func (a *Attempt) ask(lookupFn *lookups, r record) []netip.Addr {
	s := a.s
	select {
	case s.asking <- struct{}{}:
		defer func() { <-s.asking }()
	case <-a.ctx.Done():
		return nil
	}
	ctx, stop := context.WithCancel(a.ctx)
	defer stop()
	s.mu.Lock()
	found, profile := slices.Clone(s.fresh()), s.profile
	may := since(s.failedAt, failureFor+time.Minute) && profile != "" && s.last == r && s.changes == a.changes && !a.ended()
	if len(found) == 0 && may {
		s.failedAt = time.Time{}
		s.stopAsking = stop
	}
	s.mu.Unlock()
	if len(found) > 0 || !may {
		return found
	}

	url, ips, err := lookupFn.ask(ctx, profile)
	ips = slices.DeleteFunc(slices.Clone(ips), func(ip netip.Addr) bool { return !usable(ip) })
	switch {
	case err != nil:
	case url != s.url:
		err = errors.New("the service has looked up another server")
	case len(ips) == 0:
		err = errors.New("no address can be used")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopAsking = nil
	if s.last != r || s.changes != a.changes {
		return nil // the error is then only that it was ended
	}
	if err != nil {
		if s.problem != err.Error() {
			s.problem = err.Error()
			s.logf("controladdr: the network's DNS does not help to find the control server, so its last address is tried again: %v", err)
		}
		return nil
	}
	s.found, s.foundAt, s.problem = ips, time.Now(), ""
	s.fromDNS = slices.Clone(ips)
	return slices.Clone(ips)
}

// Failed is called when the server could not be reached or proved, with the
// context of the attempt. Only this, after the last address was tried, lets
// the network's DNS be asked, and only for a short time. An attempt that was
// cancelled says nothing, and neither does one from before a change.
func (a *Attempt) Failed(ctx context.Context) {
	if a == nil || errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	s := a.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changes != a.changes {
		return
	}
	switch a.from {
	case networkDNS:
		if slices.Equal(s.found, a.given) {
			s.found = nil
		}
	case lastAddress:
		if s.last == a.last {
			s.failedAt = time.Now()
		}
	}
}

// CheckKey checks the key that the server has sent when it was asked for it,
// and that it has not proved yet. What other lookups found meanwhile does not
// matter: the key came from the candidate that this Attempt got.
func (a *Attempt) CheckKey(serverKey key.MachinePublic) error {
	if a == nil {
		return nil
	}
	a.s.mu.Lock()
	from, same := a.from, a.s.last.valid(a.s.url) && serverKey == a.s.last.Key
	a.s.mu.Unlock()
	switch {
	case from == networkDNS && !same:
		return errOtherKey
	case from == lastAddress && !same:
		return errLastKey
	}
	return a.s.CheckKey(serverKey)
}

// Connected is called when the server at remote has proved that it has the
// key, before anything is sent to it. After an error it may not be used.
func (a *Attempt) Connected(remote net.Addr, serverKey key.MachinePublic) error {
	if a == nil {
		return nil
	}
	s := a.s
	if err := s.checkProven(remote, serverKey); err != nil {
		return err
	}
	s.Connected(remote, serverKey)
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.from == lastAddress {
		s.failedAt = time.Time{}
	}
	return nil
}

// checkProven: a key that was already known is not asked for again, so
// CheckKey has not seen it. At an address that only the network's DNS has
// named, it must be the remembered one, also after a logout or after an
// ordinary lookup found another address meanwhile.
func (s *Store) checkProven(remote net.Addr, serverKey key.MachinePublic) error {
	if remote == nil {
		return nil
	}
	ipp, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return nil // it is not from a lookup
	}
	ip := ipp.Addr().Unmap().WithZone("")
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.fromDNS, ip) || slices.Contains(s.resolved, ip) || s.last.valid(s.url) && serverKey == s.last.Key {
		return nil
	}
	return errOtherKey
}

const otherKeyHelp = "with another key than the remembered one, so it is not used; " +
	"if the key of your server was changed, its name must be found first: select no exit node, or turn TUN off"

var (
	errOtherKey = errors.New("the network's DNS led to a server " + otherKeyHelp)
	errLastKey  = errors.New("at the last address of the control server there is a server " + otherKeyHelp)
)

// UsableForTest takes the place of usable in tests, whose servers are on
// loopback.
var UsableForTest func(netip.Addr) bool

// usable repeats the service's check.
func usable(ip netip.Addr) bool {
	if UsableForTest != nil && testenv.InTest() {
		return UsableForTest(ip)
	}
	return ip.IsValid() && !ip.Is4In6() && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() &&
		!ip.IsLinkLocalUnicast() && ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}
