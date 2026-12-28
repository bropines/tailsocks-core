// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package controladdr

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/types/key"
)

const lookupURL, lookupHost = "http://headscale.lan:8080", "headscale.lan"

// fakeService is the TUN service.
type fakeService struct {
	on, ready bool
	takes     time.Duration
	url       string
	ips       []netip.Addr
	err       error
	meanwhile func()

	mu    sync.Mutex
	asked []string // the profiles
}

func (f *fakeService) ask(ctx context.Context, profile string) (string, []netip.Addr, error) {
	f.mu.Lock()
	f.asked = append(f.asked, profile)
	f.mu.Unlock()
	if f.meanwhile != nil {
		f.meanwhile()
	}
	select {
	case <-time.After(f.takes):
	case <-ctx.Done():
		return "", nil, ctx.Err()
	}
	return f.url, f.ips, f.err
}

func (f *fakeService) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

var (
	lastIP  = netip.MustParseAddr("192.168.1.5")
	newIP   = netip.MustParseAddr("192.168.1.7")
	otherIP = netip.MustParseAddr("fd00::7")
)

// newLookup returns a Store that has read a record with lastIP and the key.
func newLookup(t *testing.T, on *bool) (*Store, *fakeService, key.MachinePublic) {
	t.Helper()
	enable(t, on)
	f := &fakeService{on: true, ready: true, url: lookupURL, ips: []netip.Addr{newIP, otherIP}}
	EnableLookup(func() (bool, bool) { return f.on, f.ready }, f.ask)
	t.Cleanup(func() { EnableLookup(nil, nil) })
	serverKey := key.NewMachine().Public()
	dir := filepath.Join(t.TempDir(), "ab12")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileName)
	text := `{"url":"` + lookupURL + `","address":"` + lastIP.String() + `","key":"` + serverKey.String() + `"}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(lookupURL, t.Logf)
	s.Load(path)
	return s, f, serverKey
}

// wantTry makes a new Attempt. All its lookups must get the same.
func wantTry(t *testing.T, when string, s *Store, f *fakeService, asked int, want ...netip.Addr) *Attempt {
	t.Helper()
	a := s.Try()
	ctx := a.Context(t.Context())
	for range 2 {
		if got := s.Candidates(ctx, lookupHost); !slices.Equal(got, want) || f.count() != asked {
			t.Errorf("%s: %v, asked %d times; want %v, %d", when, got, f.count(), want, asked)
		}
	}
	return a
}

// The network's DNS comes only right after the last address has really
// failed, and each time that has to fail again before.
func TestLookupOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		on := true
		s, f, serverKey := newLookup(t, &on)
		ctx := t.Context()
		s.Try().Failed(ctx) // it has not got any address
		wantTry(t, "at first", s, f, 0, lastIP)
		a := wantTry(t, "the second connection of a login", s, f, 0, lastIP)
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		a.Failed(cancelled)
		if s.Try().MayAsk() {
			t.Error("a cancelled one lets the next ask")
		}
		a = wantTry(t, "after one that was cancelled", s, f, 0, lastIP)

		a.Failed(ctx)
		if !s.Try().MayAsk() {
			t.Error("it would not ask")
		}
		wantTry(t, "it has failed", s, f, 1, newIP, otherIP)
		a = wantTry(t, "the second connection", s, f, 1, newIP, otherIP)
		if s.Try().MayAsk() || f.asked[0] != "ab12" {
			t.Errorf("asked for %q, and it would ask again", f.asked)
		}
		if err := a.Connected(tcp("192.168.1.7:8080"), serverKey); err != nil {
			t.Error(err)
		}

		// Later, such as in another network: the last address comes first
		// again, also after a success with what the DNS said.
		time.Sleep(foundFor)
		a = wantTry(t, "later", s, f, 1, lastIP)
		a.Failed(ctx)
		a = wantTry(t, "and it has failed again", s, f, 2, newIP, otherIP)
		a.Failed(ctx)
		a = wantTry(t, "what the DNS said has failed too", s, f, 2, lastIP)
		a.Failed(ctx)
		a = wantTry(t, "and once more", s, f, 3, newIP, otherIP)
		a.Failed(ctx)

		// If the service refuses, the last address is there at once, and has
		// to fail again before the next question.
		f.err = errors.New("too soon")
		wantTry(t, "before the refusal", s, f, 3, lastIP).Failed(ctx)
		wantTry(t, "the refusal", s, f, 4, lastIP)
		a = wantTry(t, "after the refusal", s, f, 4, lastIP)
		f.err = nil

		// A failure counts only for a short time.
		a.Failed(ctx)
		time.Sleep(failureFor)
		a = wantTry(t, "an old failure", s, f, 4, lastIP)
		a.Failed(ctx)
		time.Sleep(failureFor - time.Second)
		a = wantTry(t, "one that is not old yet", s, f, 5, newIP, otherIP)
		a.Failed(ctx)

		// All of these begin anew, also for what still runs.
		for what, anew := range map[string]func(){
			"another network":    s.NetworkChanged,
			"an ordinary lookup": func() { s.Resolved(lookupHost, []netip.Addr{netip.MustParseAddr("192.0.2.9")}) },
		} {
			a := wantTry(t, what+": before", s, f, 5, lastIP)
			a.Failed(ctx)
			anew()
			wantTry(t, what+": after", s, f, 5, lastIP)
			a.Failed(ctx)
			wantTry(t, what+": after a failure of one from before", s, f, 5, lastIP)
		}
		a = wantTry(t, "before a connection to the last address", s, f, 5, lastIP)
		b := wantTry(t, "another one beside it", s, f, 5, lastIP)
		a.Failed(ctx)
		if err := b.Connected(tcp("192.168.1.5:8080"), serverKey); err != nil {
			t.Error(err)
		}
		a = wantTry(t, "the last address has worked", s, f, 5, lastIP)

		// What was found in one network is not for the next.
		a.Failed(ctx)
		wantTry(t, "before the change", s, f, 6, newIP, otherIP)
		s.NetworkChanged()
		wantTry(t, "after the change", s, f, 6, lastIP)
	})
}

// While the option is off, or the service would refuse, all is as without
// this step: each lookup gets the last address, the service is asked only
// once for its status, and nothing waits longer.
func TestLookupIsOff(t *testing.T) {
	for what, change := range map[string]func(*fakeService){
		"it is not turned on": func(*fakeService) { EnableLookup(nil, nil) },
		"the option is off":   func(f *fakeService) { f.on, f.ready = false, false },
		"it is off but ready": func(f *fakeService) { f.on = false },
		"it would refuse":     func(f *fakeService) { f.ready = false },
	} {
		on := true
		s, f, _ := newLookup(t, &on)
		status := 0
		Enable(func() bool { status++; return true })
		change(f)
		for range 5 {
			a := s.Try()
			if a.MayAsk() {
				t.Errorf("%s: it would take more time", what)
			}
			ctx := a.Context(t.Context())
			for range 2 { // such as for the ports 8080 and 443
				before := status
				if got := s.Candidates(ctx, lookupHost); !slices.Equal(got, []netip.Addr{lastIP}) || status != before+1 {
					t.Errorf("%s: %v, %d requests for the status", what, got, status-before)
				}
			}
			a.Failed(t.Context())

			// The request for the key does not call MayAsk.
			b := s.Try()
			before := status
			if got := s.Candidates(b.Context(t.Context()), lookupHost); !slices.Equal(got, []netip.Addr{lastIP}) || status != before+1 {
				t.Errorf("%s, for the key: %v, %d requests for the status", what, got, status-before)
			}
			b.Failed(t.Context())
		}
		if f.count() != 0 {
			t.Errorf("%s: the service was asked", what)
		}
	}
}

// Both lookups of one Attempt run at the same time. Whatever the service
// says, they get the same, so none of the ports is left without an address.
func TestLookupsAtOnce(t *testing.T) {
	for what, tt := range map[string]struct {
		err  error
		want []netip.Addr
	}{
		"it refuses": {errors.New("the owner has not allowed it"), []netip.Addr{lastIP}},
		"it answers": {nil, []netip.Addr{newIP, otherIP}},
	} {
		synctest.Test(t, func(t *testing.T) {
			on := true
			s, f, _ := newLookup(t, &on)
			f.err, f.takes = tt.err, time.Second
			for round := range 3 {
				wantTry(t, what+": before", s, f, round, lastIP).Failed(t.Context())
				a := s.Try()
				ctx := a.Context(t.Context())
				var got [4][]netip.Addr
				var wg sync.WaitGroup
				for i := range got {
					wg.Go(func() { got[i] = s.Candidates(ctx, lookupHost) })
				}
				wg.Wait()
				for i := range got {
					if !slices.Equal(got[i], tt.want) {
						t.Errorf("%s: lookup %d got %v, want %v", what, i, got[i], tt.want)
					}
				}
				if f.count() != round+1 {
					t.Errorf("%s: asked %d times, want %d", what, f.count(), round+1)
				}
				a.Failed(t.Context())
				if tt.err != nil {
					s.NetworkChanged() // or its failure lets the next one ask
				}
			}
		})
	}

	// Two Attempts that run at once, such as the key's and another login's,
	// ask once for one failure, also if that gives nothing.
	synctest.Test(t, func(t *testing.T) {
		on := true
		s, f, _ := newLookup(t, &on)
		f.err, f.takes = errors.New("too soon"), time.Second
		wantTry(t, "before", s, f, 0, lastIP).Failed(t.Context())
		var wg sync.WaitGroup
		for range 2 {
			ctx := s.Try().Context(t.Context())
			wg.Go(func() {
				if got := s.Candidates(ctx, lookupHost); !slices.Equal(got, []netip.Addr{lastIP}) {
					t.Errorf("one of two got %v", got)
				}
			})
		}
		wg.Wait()
		if f.count() != 1 {
			t.Errorf("two asked %d times for one failure", f.count())
		}
	})

	// The second one uses what the first one finds. None waits longer than it
	// lives itself.
	synctest.Test(t, func(t *testing.T) {
		on := true
		s, f, _ := newLookup(t, &on)
		f.takes = 10 * time.Second
		wantTry(t, "before", s, f, 0, lastIP).Failed(t.Context())
		first, second, short, ended := s.Try(), s.Try(), s.Try(), s.Try()
		shortCtx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		over, end := context.WithCancel(t.Context())
		end()
		if got := s.Candidates(ended.Context(over), lookupHost); got != nil || f.count() != 0 {
			t.Errorf("one that has ended: %v, asked %d times", got, f.count())
		}
		start := time.Now()
		var wg sync.WaitGroup
		wg.Go(func() {
			if got := s.Candidates(first.Context(t.Context()), lookupHost); !slices.Equal(got, f.ips) {
				t.Errorf("the first: %v", got)
			}
		})
		synctest.Wait()
		wg.Go(func() {
			if got := s.Candidates(second.Context(t.Context()), lookupHost); !slices.Equal(got, f.ips) {
				t.Errorf("the second: %v", got)
			}
		})
		// net/http does not cancel the context of the connection itself.
		lives := context.WithoutCancel(short.Context(shortCtx))
		if got := s.Candidates(lives, lookupHost); got != nil {
			t.Errorf("one that has ended while it waited: %v", got)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("one that lives for a second has waited %v", d)
		}
		wg.Wait()
		if f.count() != 1 || time.Since(start) != f.takes {
			t.Errorf("asked %d times, for %v", f.count(), time.Since(start))
		}
	})
}

// An Attempt can end while Blocked takes its time. Then it gets nothing, and
// offered stays as it is: that counts for the other Attempts too.
func TestEndedAttempt(t *testing.T) {
	for what, asked := range map[string]int{"the last address": 0, "before the question": 0, "what was found": 1, "the same again": 1} {
		on := true
		s, f, _ := newLookup(t, &on)
		if what != "the last address" {
			wantTry(t, what+": before", s, f, 0, lastIP).Failed(t.Context())
		}
		if asked > 0 {
			wantTry(t, what+": it has failed", s, f, 1, newIP, otherIP)
		}
		life, end := context.WithCancel(t.Context())
		defer end()
		ctx := context.WithoutCancel(s.Try().Context(life))
		if what == "the same again" {
			if got := s.Candidates(ctx, lookupHost); !slices.Equal(got, f.ips) {
				t.Errorf("%s: the first time: %v", what, got)
			}
		}
		checks := 0
		Enable(func() bool {
			checks++
			end()
			s.mu.Lock()
			defer s.mu.Unlock()
			s.offered = false // as an ordinary lookup does
			return true
		})
		got := s.Candidates(ctx, lookupHost)
		if got != nil || s.offered || checks != 1 || f.count() != asked {
			t.Errorf("%s: %v, offered %v, %d checks, asked %d times", what, got, s.offered, checks, f.count())
		}
	}
}

// A change also ends the question that runs, and with it the service's lookup.
func TestLookupStops(t *testing.T) {
	for what, change := range map[string]func(*Store){
		"another network":    (*Store).NetworkChanged,
		"an ordinary lookup": func(s *Store) { s.Resolved(lookupHost, []netip.Addr{netip.MustParseAddr("192.0.2.9")}) },
		"a logout":           (*Store).Forget,
	} {
		synctest.Test(t, func(t *testing.T) {
			on := true
			s, f, _ := newLookup(t, &on)
			f.takes = 10 * time.Second
			wantTry(t, what+": before", s, f, 0, lastIP).Failed(t.Context())
			start := time.Now()
			a := s.Try()
			ctx := a.Context(t.Context())
			var got []netip.Addr
			var wg sync.WaitGroup
			wg.Go(func() { got = s.Candidates(ctx, lookupHost) })
			time.Sleep(time.Second)
			if f.count() != 1 {
				t.Errorf("%s: nothing was asked, so this proves nothing", what)
			}
			change(s)
			wg.Wait()
			want := []netip.Addr{lastIP}
			if what == "a logout" {
				want = nil
			}
			if d := time.Since(start); d != time.Second || !slices.Equal(got, want) || s.problem != "" {
				t.Errorf("%s: after %v: %v, want %v; the problem %q", what, d, got, want, s.problem)
			}
			a.Failed(t.Context())
			if s.Try().MayAsk() || f.count() != 1 {
				t.Errorf("%s: it would ask again, or has: %d times", what, f.count())
			}
		})
	}
}

// Nothing but an Attempt of this Store gets any candidate, and it gets none
// without the block or for another name.
func TestOnlyAttempts(t *testing.T) {
	for _, failed := range []bool{false, true} {
		on := true
		s, f, _ := newLookup(t, &on)
		other := New(lookupURL, t.Logf)
		if failed {
			wantTry(t, "before", s, f, 0, lastIP).Failed(t.Context())
		}
		ctx := s.Try().Context(t.Context())
		none := func(what string, ctx context.Context, host string) {
			t.Helper()
			if got := s.Candidates(ctx, host); got != nil || f.count() != 0 {
				t.Errorf("failed before %v, %s: %v, asked %d times", failed, what, got, f.count())
			}
		}
		none("outside of one", t.Context(), lookupHost)
		none("in one of another account", other.Try().Context(t.Context()), lookupHost)
		none("another name", ctx, "derp.lan")
		on = false
		none("the block is off", ctx, lookupHost)
		on = true
		s.Forget()
		none("after a logout", ctx, lookupHost)
		none("a new one after a logout", s.Try().Context(t.Context()), lookupHost)
	}
	var s *Store
	a := s.Try()
	if ctx := a.Context(t.Context()); ctx != t.Context() || a.MayAsk() || a.CheckKey(key.MachinePublic{}) != nil ||
		a.Connected(tcp("192.168.1.7:8080"), key.MachinePublic{}) != nil || s.Candidates(ctx, lookupHost) != nil {
		t.Error("a nil Store does something")
	}
	a.Failed(t.Context())
	s.NetworkChanged()
}

// What the service must not say is not used.
func TestLookupAnswer(t *testing.T) {
	for what, change := range map[string]func(*Store, *fakeService){
		"another server":            func(_ *Store, f *fakeService) { f.url = "http://other.lan:8080" },
		"another port":              func(_ *Store, f *fakeService) { f.url = "http://headscale.lan:80" },
		"nothing found":             func(_ *Store, f *fakeService) { f.ips = nil },
		"nothing that is used":      func(_ *Store, f *fakeService) { f.ips = []netip.Addr{netip.MustParseAddr("127.0.0.1"), {}} },
		"another network meanwhile": func(s *Store, f *fakeService) { f.meanwhile = s.NetworkChanged },
	} {
		on := true
		s, f, _ := newLookup(t, &on)
		change(s, f)
		wantTry(t, what+": before", s, f, 0, lastIP).Failed(t.Context())
		wantTry(t, what, s, f, 1, lastIP)
		f.meanwhile = nil
		wantTry(t, what+": the next", s, f, 1, lastIP)
	}
	on := true
	s, f, _ := newLookup(t, &on)
	wantTry(t, "before a logout", s, f, 0, lastIP).Failed(t.Context())
	f.meanwhile = s.Forget
	wantTry(t, "a logout meanwhile", s, f, 1)
}

// The remembered key is the only one that counts at an address of the
// network's DNS, however late the server there answers and whatever other
// lookups find meanwhile, and none of it is remembered.
func TestLookupKey(t *testing.T) {
	for _, from := range []string{"the last address", "the network's DNS"} {
		on := true
		s, f, serverKey := newLookup(t, &on)
		otherKey := key.NewMachine().Public()
		a := wantTry(t, "at first", s, f, 0, lastIP)
		if from != "the last address" {
			a.Failed(t.Context())
			a = wantTry(t, "it has failed", s, f, 1, newIP, otherIP)
		}
		check := func(when string, good bool) {
			t.Helper()
			if err := a.CheckKey(serverKey); (err == nil) != good {
				t.Errorf("%s, %s: the remembered key: %v", from, when, err)
			}
			for _, k := range []key.MachinePublic{otherKey, {}} {
				if err := a.CheckKey(k); err == nil || !strings.Contains(err.Error(), "another key") {
					t.Errorf("%s, %s: another key: %v", from, when, err)
				}
			}
		}
		check("at first", true)
		s.Resolved(lookupHost, []netip.Addr{netip.MustParseAddr("192.0.2.9")})
		check("another lookup works again", true)
		s.Forget()
		check("after a logout", false)
	}

	on := true
	s, f, serverKey := newLookup(t, &on)
	otherKey := key.NewMachine().Public()
	wantTry(t, "at first", s, f, 0, lastIP).Failed(t.Context())
	a := wantTry(t, "it has failed", s, f, 1, newIP, otherIP)
	proven := func(when string, good, bad bool) {
		t.Helper()
		for k, want := range map[key.MachinePublic]bool{serverKey: good, otherKey: bad} {
			for _, to := range []string{"192.168.1.7:8080", "[fd00::7]:443", "[::ffff:192.168.1.7]:8080"} {
				if err := a.Connected(tcp(to), k); (err == nil) != want {
					t.Errorf("%s: %s with the remembered key %v: %v", when, to, k == serverKey, err)
				}
			}
			if err := a.Connected(tcp("192.0.2.1:8080"), k); err != nil {
				t.Errorf("%s: an address that is not from the DNS: %v", when, err)
			}
		}
	}
	proven("at first", true, false)
	if r, _ := s.remembered(); r.Address != lastIP {
		t.Errorf("%v is remembered", r.Address)
	}
	path := filepath.Join(t.TempDir(), FileName)
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("something was saved")
	}
	a.Failed(t.Context())
	proven("after it has failed", true, false)
	s.NetworkChanged()
	proven("in another network", true, false)
	s.Resolved(lookupHost, []netip.Addr{netip.MustParseAddr("192.0.2.9")})
	proven("after an ordinary lookup found another address", true, false)
	s.Forget()
	proven("after a logout", false, false)

	// Once an ordinary lookup finds such an address too, other keys count:
	// that is what it always did.
	s, f, serverKey = newLookup(t, &on)
	wantTry(t, "at first", s, f, 0, lastIP).Failed(t.Context())
	a = wantTry(t, "it has failed", s, f, 1, newIP, otherIP)
	s.Resolved(lookupHost, []netip.Addr{newIP, otherIP})
	proven("after an ordinary lookup found these", true, true)
}

func TestLookupUsable(t *testing.T) {
	for a, want := range map[string]bool{
		"192.168.1.5": true, "100.64.0.1": true, "192.0.2.1": true, "fd00::1": true, "2001:db8::1": true,
		"127.0.0.1": false, "::1": false, "0.0.0.0": false, "169.254.1.1": false, "fe80::1": false, "224.0.0.1": false,
		"255.255.255.255": false, "::ffff:192.168.1.5": false, "fd00::1%eth0": false,
	} {
		if got := usable(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
}
