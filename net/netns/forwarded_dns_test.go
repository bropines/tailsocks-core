// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netns_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/envknob"
	"tailscale.com/health"
	"tailscale.com/net/dns/resolver"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsdial"
	"tailscale.com/types/dnstype"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus/eventbustest"
)

// countingDialer stands for the SOCKS5 proxy. It connects directly, so that
// the server is reached in any case.
type countingDialer struct {
	netns.Dialer
	n *atomic.Int32
}

func (d countingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.n.Add(1)
	return d.Dialer.DialContext(ctx, network, addr)
}

// TestForwardedDNSWithoutProxy: ALL_PROXY is for tailscaled's own connections.
// Questions that it passes on for the user go there too over TCP and DoH, but
// not with TS_DNS_WITHOUT_CONTROL_PROXY. Beside an exit node that the kill
// switch protects, that changes nothing. Everything is on this computer.
// (TailSocks desktop)
func TestForwardedDNSWithoutProxy(t *testing.T) {
	const knob = "TS_DNS_WITHOUT_CONTROL_PROXY"
	t.Cleanup(func() { envknob.Setenv(knob, "") })
	for _, value := range []string{"", "0", "1"} {
		envknob.Setenv(knob, value)
		t.Run("set to "+strconv.Quote(value), func(t *testing.T) {
			forwardedDNS(t, value == "1", nil)
		})
	}
	// Not yet known whether there is an exit node: the kill switch protects.
	want := 0
	for _, value := range []string{"", "1"} {
		envknob.Setenv(knob, value)
		t.Run("protected, set to "+strconv.Quote(value), func(t *testing.T) {
			g := &tsdial.ExitGuard{}
			if !g.Enforcing() {
				t.Fatal("this checks nothing: the kill switch does not protect")
			}
			n := forwardedDNS(t, false, g)
			if value == "" {
				want = n
			} else if n != want {
				t.Errorf("%d connections went through the proxy, %d without the setting", n, want)
			}
		})
	}
}

// forwardedDNS asks in every way, and checks whether the proxy was used,
// unless there is a guard. It returns how often it was.
func forwardedDNS(t *testing.T, direct bool, guard *tsdial.ExitGuard) (total int) {
	// The DoH question fails. Nothing else may be asked then.
	envknob.Setenv("TS_DNS_RESCUE", "0")
	t.Cleanup(func() { envknob.Setenv("TS_DNS_RESCUE", "") })
	for _, routes := range []string{"false", "true"} {
		for _, kind := range []string{"tcp", "doh"} {
			t.Run(kind+" routes="+routes, func(t *testing.T) {
				const knob = "TS_DEBUG_DNS_FORWARD_USE_ROUTES"
				envknob.Setenv(knob, routes)
				t.Cleanup(func() { envknob.Setenv(knob, "") })

				var proxied atomic.Int32
				t.Cleanup(netns.SetWrapDialerForTest(func(d netns.Dialer) netns.Dialer {
					return countingDialer{d, &proxied}
				}))

				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				reached := make(chan struct{})
				var once sync.Once
				go func() {
					for {
						c, err := ln.Accept()
						if err != nil {
							return
						}
						once.Do(func() { close(reached) })
						// For DoH the TLS handshake fails here. Only the way
						// that the connection took matters.
						if kind == "tcp" {
							answerTCP(c)
						}
						c.Close()
					}
				}()
				t.Cleanup(func() { ln.Close() })

				bus := eventbustest.NewBus(t)
				d := tsdial.NewDialer(netmon.NewStatic())
				d.SetBus(bus)
				d.ExitGuard = guard
				// With a network map there are routes, and then UserDial
				// uses SystemDial for other addresses.
				d.SetRoutes([]netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}, nil)
				r := resolver.New(t.Logf, nil, d, health.NewTracker(bus), nil)
				t.Cleanup(r.Close)
				server := ln.Addr().String()
				if kind == "doh" {
					server = "https://" + server + "/dns-query"
				}
				if err := r.SetConfig(resolver.Config{Routes: map[dnsname.FQDN][]*dnstype.Resolver{
					".": {{Addr: server}},
				}}); err != nil {
					t.Fatal(err)
				}

				q := dnsmessage.Message{
					Header: dnsmessage.Header{ID: 1, RecursionDesired: true},
					Questions: []dnsmessage.Question{{
						Name: dnsmessage.MustNewName("site.invalid."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
					}},
				}
				b, err := q.Pack()
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				_, err = r.Query(ctx, b, "tcp", netip.MustParseAddrPort("127.0.0.1:1"))
				if kind == "tcp" && err != nil {
					t.Errorf("no answer: %v", err)
				}
				select {
				case <-reached:
				default:
					t.Fatalf("this checks nothing, nobody asked the server: %v", err)
				}
				n := proxied.Load()
				total += int(n)
				if guard == nil && direct != (n == 0) {
					t.Errorf("direct: %v, but %d connections went through the proxy", direct, n)
				}

				// The control: tailscaled's own connections still do.
				c, err := d.SystemDial(ctx, "tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				c.Close()
				if proxied.Load() == n {
					t.Error("tailscaled's own connection did not go through the proxy")
				}
			})
		}
	}
	return total
}

// answerTCP answers one question over TCP with an empty answer.
func answerTCP(c net.Conn) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var n uint16
	if binary.Read(c, binary.BigEndian, &n) != nil {
		return
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		return
	}
	var m dnsmessage.Message
	if m.Unpack(b) != nil || len(m.Questions) != 1 || !strings.HasSuffix(m.Questions[0].Name.String(), ".invalid.") {
		return
	}
	m.Response, m.Additionals = true, nil
	if out, err := m.Pack(); err == nil {
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
	}
}
