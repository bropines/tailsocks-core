// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package controladdr remembers the last address of an account's own control
// server. (TailSocks desktop)
//
// While the TUN service blocks (docs/TUN.md in the desktop repository), DNS is
// closed outside the tunnel, also for tailscaled. If the tunnel does not work
// either, a control server that is given by its name is not found, and TUN
// cannot come back by itself. Upstream saves the address only of a server with
// a valid certificate and no private address.
//
// So this remembers where the server really was, and tries it there once every
// ordinary way to look its name up has failed, and only while the service says
// that its block is on. It is a candidate and nothing more: the name stays in
// the Host header and in TLS, and the certificate and the Noise key are
// checked as always. Nothing about it is cached, so each connection asks the
// ordinary ways first.
//
// One check is added for the candidate. A private address belongs to somebody
// else in another network, and an http:// server's Noise key comes over plain
// HTTP from whoever answers. So the address is remembered with the key that
// the server proved there, and a server that shows another one is refused
// before it gets anything else. That protects against everyone who took the
// address over later. It does not protect if the first answer was forged: then
// the forger's address and key are what was remembered.
package controladdr

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"tailscale.com/atomicfile"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// FileName is in the folder of the account's profile.
const FileName = "control-address.json"

var blocked atomic.Pointer[func() bool]

// Enable turns all of this on. f says whether the service's block is on now.
// It may take some seconds, and must return false if that is not known.
// cmd/tailscaled calls it at its start, and only if the service blocks.
func Enable(f func() bool) { blocked.Store(&f) }

// Blocked reports what Enable's function says now, or false without one.
func Blocked() bool {
	f := blocked.Load()
	return f != nil && (*f)()
}

// record is the file.
type record struct {
	URL     string            `json:"url"` // from normalize
	Address netip.Addr        `json:"address"`
	Key     key.MachinePublic `json:"key"` // the Noise key that the server proved there
}

func (r record) valid(url string) bool {
	return r.URL == url && r.Address.IsValid() && !r.Address.IsUnspecified() && !r.Address.IsMulticast() && !r.Key.IsZero()
}

// Store is for one control client. A nil Store does nothing.
type Store struct {
	url, host string
	logf      logger.Logf

	mu       sync.Mutex
	last     record       // not valid without one
	resolved []netip.Addr // what an ordinary lookup found last
	offered  bool         // the last lookup got the candidate
	proven   bool         // last is from a connection of this Store
	saved    string       // where last was written
	failed   bool         // it could not be, and the caller knows

	lookupState // see lookup.go
}

// New returns nil unless this is turned on and the server is the account's
// own, given by a name.
func New(serverURL string, logf logger.Logf) *Store {
	if blocked.Load() == nil {
		return nil
	}
	u, host, ok := normalize(serverURL)
	if !ok {
		return nil
	}
	return &Store{url: u, host: host, logf: logf, lookupState: lookupState{asking: make(chan struct{}, 1)}}
}

// normalize returns the scheme, the name and the port as one text.
func normalize(serverURL string) (text, host string, ok bool) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", "", false
	}
	port := u.Port()
	switch scheme := strings.ToLower(u.Scheme); {
	case port != "" && (scheme == "http" || scheme == "https"):
	case scheme == "http":
		port = "80"
	case scheme == "https":
		port = "443"
	default:
		return "", "", false
	}
	host = lower(u.Hostname())
	if _, err := netip.ParseAddr(host); err == nil || host == "" {
		return "", "", false // it needs no lookup
	}
	if host == "tailscale.com" || strings.HasSuffix(host, ".tailscale.com") {
		return "", "", false // upstream's own ways find these
	}
	return strings.ToLower(u.Scheme) + "://" + net.JoinHostPort(host, port), host, true
}

func lower(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

// Load reads what an earlier tailscaled remembered for this account. One for
// another server is not used.
func (s *Store) Load(path string) {
	if s == nil {
		return
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var r record
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	if err == nil && r.URL == s.url && !r.valid(s.url) {
		err = errors.New("it makes no sense")
	}
	if err != nil {
		s.logf("controladdr: the last address of the control server cannot be used: %s: %v", path, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.valid(s.url) && !s.last.valid(s.url) {
		s.last = r
		s.recordIs(path)
	}
}

// Resolved is called when an ordinary lookup has found host.
func (s *Store) Resolved(host string, ips []netip.Addr) {
	if s == nil || lower(host) != s.host {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resolved, s.offered = slices.Clone(ips), false
	s.beginAnew()
}

// Connected is called when the server at remote has proved that it has the
// key. Only an address that an ordinary lookup found is remembered: remote can
// also be a proxy, or come from elsewhere.
func (s *Store) Connected(remote net.Addr, serverKey key.MachinePublic) {
	if s == nil || remote == nil {
		return
	}
	ipp, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return
	}
	r := record{URL: s.url, Address: ipp.Addr().Unmap().WithZone(""), Key: serverKey}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offered || !r.valid(s.url) || !slices.Contains(s.resolved, r.Address) {
		return
	}
	if r != s.last {
		s.last, s.saved = r, ""
	}
	s.proven = true
}

func (s *Store) remembered() (r record, ok bool) {
	if s == nil {
		return r, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last, s.last.valid(s.url)
}

// Ready reports whether Candidate would return something for the server.
func (s *Store) Ready() bool {
	_, ok := s.remembered()
	return ok && Blocked()
}

// Candidate is asked for host once every ordinary lookup has failed.
func (s *Store) Candidate(host string) (netip.Addr, bool) {
	return s.candidate(host, nil)
}

// candidate is for the Attempt a, or for none. For one that has ended, also
// while Blocked took its time, it does nothing: offered counts for the others
// too.
func (s *Store) candidate(host string, a *Attempt) (netip.Addr, bool) {
	r, ok := s.remembered()
	if !ok || lower(host) != s.host || a.ended() || !Blocked() {
		return netip.Addr{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last != r || a.ended() {
		return netip.Addr{}, false // forgotten meanwhile, or a newer one
	}
	s.offered = true
	if a != nil {
		a.from, a.last = lastAddress, r
	}
	s.logf("controladdr: the control server's name was not found, and the block is on; trying its last address %v", r.Address)
	return r.Address, true
}

// CheckKey checks the key that a server has sent when it was asked for it, and
// that it has not proved yet.
func (s *Store) CheckKey(serverKey key.MachinePublic) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.offered || s.last.valid(s.url) && serverKey == s.last.Key {
		return nil
	}
	return fmt.Errorf("at the last address of the control server there is a server with another key, so it is not used; "+
		"if the key of your server was changed, its name must be found first: select no exit node, or turn TUN off (%v)", s.last.Address)
}

// Save writes the address to path, if a connection of this Store has proved it
// and it is not there yet. After an error it tries again, but returns only the
// first error until it has worked: it is called for every network map.
func (s *Store) Save(path string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.proven || s.saved == path {
		return nil
	}
	b, err := json.Marshal(s.last)
	if err == nil {
		err = atomicfile.WriteFile(path, b, 0600)
	}
	if err != nil {
		if s.failed {
			return nil
		}
		s.failed = true
		return err
	}
	s.saved, s.failed = path, false
	s.recordIs(path)
	return nil
}

// Forget forgets everything, such as after a logout. A key that a candidate
// has sent before that is still refused.
func (s *Store) Forget() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last, s.resolved, s.proven, s.saved = record{}, nil, false, ""
	s.profile = ""
	s.beginAnew()
}
