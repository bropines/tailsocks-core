// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tailsocks_fake_resolv

package tsdial

// TailSocks: the system's search domains. They are in /etc/resolv.conf, which
// no test may change, so this replaces what Go has read from there. Go hides
// it, hence the tag and the flag:
//
//	go test -tags tailsocks_fake_resolv -ldflags=-checklinkname=0 -run TestExitSearch ./net/tsdial
//
// The types are those of Go 1.27 (net/dnsclient_unix.go, net/dnsconfig.go).
// Compare them after an update: the controls fail if this has no effect, but
// not everything that could be wrong shows there.
//
// Each DNS connection ends in a pipe of the test, nothing leaves it.

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	_ "unsafe"

	"golang.org/x/net/dns/dnsmessage"
)

type goDNSConfig struct {
	servers       []string
	search        []string
	ndots         int
	timeout       time.Duration
	attempts      int
	rotate        bool
	unknownOpt    bool
	lookup        []string
	err           error
	mtime         time.Time
	soffset       uint32
	singleRequest bool
	useTCP        bool
	trustAD       bool
	noReload      bool
}

type goResolverConfig struct {
	initOnce    sync.Once
	ch          chan struct{}
	lastChecked time.Time
	dnsConfig   atomic.Pointer[goDNSConfig]
}

//go:linkname goResolvConf net.resolvConf
var goResolvConf goResolverConfig

const searchDomain = "tailnet.ts.net."

func fakeResolvConf(t *testing.T, ndots int) {
	t.Helper()
	goResolvConf.initOnce.Do(func() { goResolvConf.ch = make(chan struct{}, 1) })
	old := goResolvConf.dnsConfig.Load()
	goResolvConf.dnsConfig.Store(&goDNSConfig{
		servers: []string{"127.0.0.1:1"}, search: []string{searchDomain}, ndots: ndots,
		timeout: time.Second, attempts: 1, noReload: true,
	})
	t.Cleanup(func() {
		if old != nil { // without one there is nothing to go back to
			goResolvConf.dnsConfig.Store(old)
		}
	})
}

// nameServer answers NXDOMAIN and records the names it is asked for.
type nameServer struct {
	mu    sync.Mutex
	names []string
}

func (s *nameServer) dial() (net.Conn, error) {
	client, srv := net.Pipe()
	go func() {
		defer srv.Close()
		var n uint16
		if binary.Read(srv, binary.BigEndian, &n) != nil {
			return
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(srv, b); err != nil {
			return
		}
		var m dnsmessage.Message
		if m.Unpack(b) != nil || len(m.Questions) != 1 {
			return
		}
		s.mu.Lock()
		s.names = append(s.names, m.Questions[0].Name.String())
		s.mu.Unlock()
		m.Response, m.RecursionAvailable, m.Additionals, m.RCode = true, true, nil, dnsmessage.RCodeNameError
		if out, err := m.Pack(); err == nil {
			srv.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
		}
	}()
	return client, nil
}

func (s *nameServer) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := slices.Clone(s.names)
	slices.Sort(names)
	return slices.Compact(names)
}

// TestExitSearch: a name is checked to be public before it may be asked on the
// device's own network. Go must not make another one of it after that.
func TestExitSearch(t *testing.T) {
	const name = "name.example"
	longer := name + "." + searchDomain
	for _, tt := range []struct {
		desc       string
		ndots      int
		public     bool
		allowed    bool // the server is in an allowed network
		routeUp    bool
		search     bool // SearchDomains
		wantDirect []string
		wantExit   []string
	}{
		{"direct DNS", 1, true, false, true, false, []string{name + "."}, nil},
		{"direct DNS, the search domain first", 5, true, false, true, false, []string{name + "."}, nil},
		{"allowed server", 1, true, true, true, false, []string{name + "."}, nil},
		{"allowed server, exit node lost", 1, true, true, false, false, []string{name + "."}, nil},
		{"allowed server, the search domain first", 5, true, true, true, false, []string{name + "."}, nil},
		// The controls: the fake domain works, and through the exit node
		// other names still use it.
		{"not public", 1, false, true, true, false, nil, []string{name + ".", longer}},
		// The option brings the longer names back, which is the leak.
		{"direct DNS with the option", 1, true, false, true, true, []string{name + ".", longer}, nil},
		{"allowed server with the option", 1, true, true, true, true, []string{name + ".", longer}, nil},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			fakeResolvConf(t, tt.ndots)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			var direct, exit nameServer
			server := netip.MustParseAddrPort("192.0.2.53:53")
			g := &ExitGuard{Resolvers: []netip.AddrPort{server}, DirectDNS: !tt.allowed, SearchDomains: tt.search}
			if tt.allowed {
				g.Allow = []netip.Prefix{netip.PrefixFrom(server.Addr(), 32)}
				g.SetTailnet(func(netip.Addr) (in, known bool) { return false, true })
			}
			g.SetPrefs(true, false)
			g.SetRoutes(func(netip.Addr) bool { return tt.routeUp }, up(tt.routeUp))
			g.SetPublicName(func(n string) bool { return tt.public && n == name })
			exitDial := func(context.Context, netip.AddrPort) (net.Conn, error) {
				if !tt.allowed {
					return nil, errors.New("test: the exit node does not answer")
				}
				return exit.dial()
			}
			d := &Dialer{
				UseNetstackForIP: func(netip.Addr) bool { return tt.routeUp },
				NetstackDialTCP:  exitDial,
				NetstackDialUDP:  exitDial,
				ExitGuard:        g,
			}
			d.SetRoutes([]netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}, nil) // so that SystemDial is used
			d.SetSystemDialerForTest(func(_ context.Context, _, addr string) (net.Conn, error) {
				if addr != server.String() {
					t.Errorf("dialed %s directly", addr)
				}
				return direct.dial()
			})

			ipps, err := d.userDialResolveAll(ctx, "tcp4", name+":80")
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
				t.Errorf("resolved to %v, %v; want not found", ipps, err)
			}
			if got := direct.asked(); !slices.Equal(got, tt.wantDirect) {
				t.Errorf("asked directly for %q, want %q", got, tt.wantDirect)
			}
			if got := exit.asked(); !slices.Equal(got, tt.wantExit) {
				t.Errorf("asked through the exit node for %q, want %q", got, tt.wantExit)
			}
		})
	}
}
