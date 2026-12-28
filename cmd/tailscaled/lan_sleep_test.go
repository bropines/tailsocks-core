// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy && !ts_omit_netstack

package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/net/lanaddr"
)

// lanClocks are fake ones: awake, with sleep, and the wall clock.
type lanClocks struct {
	now lanaddr.Clocks
	err error
}

func (c *lanClocks) read() (lanaddr.Clocks, error) { return slices.Clone(c.now), c.err }

func (c *lanClocks) goOn(awake, sleep time.Duration) {
	c.now = lanaddr.Clocks{c.now[0] + awake, c.now[1] + awake + sleep, c.now[2] + awake + sleep}
}

func newLANSleepTest(t *testing.T, cfg lanConfig) (*lanTest, *lanClocks) {
	c := &lanClocks{now: lanaddr.Clocks{time.Hour, 2 * time.Hour, 3 * time.Hour}}
	cfg.Addresses = []lanaddr.Address{lanV4, lanBr}
	fixture := newLANTest(t, cfg)
	fixture.p.sleep.read = c.read
	return fixture, c
}

// Nobody has told that this computer was asleep. Each of these stays open if
// the chosen interface and address stayed the same, and closes with the reason
// otherwise (other interface, gone address, or unreadable clocks). Without sleep,
// and with "return" or an older layer, all of it goes on.
func TestLANNoticesSleep(t *testing.T) {
	before := lanaddr.Clocks{time.Hour, 2 * time.Hour, 3 * time.Hour}
	checks := map[string]func(fixture *lanTest) (refused bool){
		"a connection": func(fixture *lanTest) bool {
			c := fixture.dial(lanV4, 41001, "192.168.1.9")
			if c == nil {
				fixture.t.Fatal("there is no listener")
			}
			defer c.Close()
			got := make(chan error, 1)
			go func() { _, err := fixture.served[0][0].Accept(); got <- err }()
			select {
			case err := <-got:
				return err != nil
			case <-time.After(5 * time.Second):
				fixture.t.Fatal("neither accepted nor closed")
				return false
			}
		},
		"a UDP port": func(fixture *lanTest) bool {
			pc, err := proxyUDPListen(&lanTestConn{nil, netip.MustParseAddrPort("192.168.1.5:41001"), netip.MustParseAddrPort("192.168.1.9:50000")})
			if err == nil {
				pc.Close()
			}
			return err != nil && len(fixture.udp) == 0 && (strings.Contains(err.Error(), "asleep") || strings.Contains(err.Error(), "another interface"))
		},
		"the state": func(fixture *lanTest) bool {
			s := fixture.p.answer()
			return !s.Addresses[0].Open && !s.Addresses[1].Open
		},
		"a look": func(fixture *lanTest) bool { fixture.p.look(false); return fixture.p.at[0].open == nil },
	}
	for name, check := range checks {
		for _, tt := range []struct {
			what      string
			cfg       lanConfig
			sleep     time.Duration
			err       error
			moveIface bool
			why       string
		}{
			{"asleep, same network", lanConfig{Clocks: before}, 2 * time.Second, nil, false, ""},
			{"asleep, other interface", lanConfig{Clocks: before}, 2 * time.Second, nil, true, lanClosedAddress},
			{"the clocks cannot be read", lanConfig{Clocks: before}, 0, errors.New("no clock, asleep"), false, lanClosedUnknown},
			{"CONTROL: awake", lanConfig{Clocks: before}, 0, nil, false, ""},
			{"with return", lanConfig{Clocks: before, Return: true}, time.Hour, nil, false, ""},
			{"an older layer", lanConfig{}, time.Hour, nil, false, ""},
		} {
			fixture, c := newLANSleepTest(t, tt.cfg)
			fixture.p.look(true)
			fixture.want("at first", "", "")
			c.goOn(time.Hour, tt.sleep)
			c.err = tt.err
			if tt.moveIface {
				fixture.set(func() {
					fixture.ifaces[0].Index++
					fixture.ifaces[1].Index++
				})
			}
			if refused := check(fixture); refused != (tt.why != "") {
				t.Errorf("%s, %s: refused: %v", name, tt.what, refused)
			}
			fixture.want(name+", "+tt.what, tt.why, tt.why)
			if open := fixture.dial(lanBr, 41002, "192.168.64.9") != nil; open != (tt.why == "") {
				t.Errorf("%s, %s: the other address is open: %v", name, tt.what, open)
			}
			if tt.why != "" {
				c.err = nil
				fixture.p.look(true)
				fixture.want("later without automatic return", tt.why, tt.why)
			}
			fixture.p.closeAll(lanProblem{lanClosedUnknown, errors.New("next")})
		}
	}
}

// The time since the layer has read the clocks counts too: nothing is opened
// if this computer was asleep on the way here, not even for a moment.
func TestLANSleepBeforeOpening(t *testing.T) {
	before := lanaddr.Clocks{time.Hour, 2 * time.Hour, 3 * time.Hour}
	for _, tt := range []struct {
		what string
		cfg  lanConfig
		why  string
	}{
		{"asleep", lanConfig{Clocks: before}, lanClosedSleep},
		{"with return", lanConfig{Clocks: before, Return: true}, ""},
		{"an older layer", lanConfig{}, ""},
		{"clocks of something else", lanConfig{Clocks: before[:1]}, lanClosedUnknown},
		{"no clocks in the list", lanConfig{Clocks: lanaddr.Clocks{}}, lanClosedUnknown},
	} {
		fixture, c := newLANSleepTest(t, tt.cfg)
		c.goOn(time.Second, 5*time.Second)
		fixture.p.look(true)
		fixture.want(tt.what, tt.why, tt.why)
		if (len(fixture.lns) == 0) != (tt.why != "") {
			t.Errorf("%s: %d ports were opened", tt.what, len(fixture.lns))
		}
	}
}

// The wall clock can be a little off for as long as it runs. A short sleep
// that only it shows is still noticed after that.
func TestLANSleepLongRun(t *testing.T) {
	fixture, c := newLANSleepTest(t, lanConfig{Clocks: lanaddr.Clocks{time.Hour, 2 * time.Hour, 3 * time.Hour}})
	fixture.p.look(true)
	for range 1000 {
		c.goOn(time.Hour, 0)
		c.now[2] += 500 * time.Millisecond
		fixture.p.answer()
	}
	fixture.want("after a thousand hours", "", "")
	c.goOn(time.Minute, 0)
	c.now[2] += 5 * time.Second
	// Only a detected sleep triggers an interface check in answer().
	// One address moved while the other can safely stay open.
	fixture.set(func() { fixture.ifaces[0].Index++ })
	fixture.p.answer()
	fixture.want("asleep", lanClosedAddress, "")
}

// "open" only means that there was no sleep if that was checked.
func TestLANSleepChecked(t *testing.T) {
	for _, tt := range []struct {
		cfg  lanConfig
		want bool
	}{
		{lanConfig{Clocks: lanaddr.Clocks{time.Hour, 2 * time.Hour, 3 * time.Hour}}, true},
		{lanConfig{Return: true}, true},
		{lanConfig{}, false},
	} {
		fixture, _ := newLANSleepTest(t, tt.cfg)
		fixture.p.look(true)
		if s := fixture.p.answer(); s.SleepChecked != tt.want || !s.Addresses[0].Open {
			t.Errorf("%+v: %+v", tt.cfg, s)
		}
	}
	if s := (*lanProxy)(nil).answer(); s.SleepChecked || len(s.Addresses) != 0 {
		t.Errorf("without TS_LAN_PROXY: %+v", s)
	}
}

// The clocks come from TS_LAN_PROXY, and an older layer sends none.
func TestLANConfigClocks(t *testing.T) {
	const start = `{"addresses":[{"interface":"en0","address":"192.168.1.5"}],"nodes":"/x"`
	for s, want := range map[string]lanaddr.Clocks{start + `}`: nil, start + `,"clocks":[1,2,3]}`: {1, 2, 3}} {
		cfg, err := parseLANConfig(s, "secret")
		if err != nil || !slices.Equal(cfg.Clocks, want) || (cfg.Clocks == nil) != (want == nil) {
			t.Errorf("%s: %+v, %v", s, cfg, err)
			continue
		}
		p := newLANProxy(t.Logf, cfg, 1, 2, func(net.Listener, net.Listener) { t.Error("served") })
		if !slices.Equal(p.sleep.last, want) {
			t.Errorf("%s: it starts from %v", s, p.sleep.last)
		}
	}
	if os.Getenv("TS_LAN_PROXY") != "" {
		t.Error("the test's own environment has it")
	}
}
