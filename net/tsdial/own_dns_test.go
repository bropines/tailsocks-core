// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/util/dnsname"
)

// fakeOwn is tailscaled's resolver: names with their A records, everything
// else NXDOMAIN, or SERVFAIL for those in fail.
type fakeOwn struct {
	a        map[string][4]byte
	fail     map[string]bool
	search   []dnsname.FQDN
	tailnet  []dnsname.FQDN
	upstream bool
	truncate bool // UDP answers have TC and no records

	mu       sync.Mutex
	asked    []string // "name type"
	families []string // of the questions, as the client said
}

func (f *fakeOwn) Query(_ context.Context, q []byte, family string, _ netip.AddrPort) ([]byte, error) {
	f.mu.Lock()
	f.families = append(f.families, family)
	truncate := f.truncate && family == "udp"
	f.mu.Unlock()
	b := f.answer(q)
	if truncate {
		f.mu.Lock()
		f.asked = f.asked[:len(f.asked)-1] // counted once, with TCP
		f.mu.Unlock()
		b[2] |= 0x02
		var m dnsmessage.Message
		m.Unpack(b)
		m.Answers = nil
		b, _ = m.Pack()
	}
	return b, nil
}

func (f *fakeOwn) answer(q []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil || len(m.Questions) != 1 {
		panic("bad question")
	}
	qq := m.Questions[0]
	f.mu.Lock()
	f.asked = append(f.asked, qq.Name.String()+" "+qq.Type.String())
	f.mu.Unlock()
	m.Response = true
	name := qq.Name.String()
	a, ok := f.a[name]
	switch {
	case f.fail[name]:
		m.RCode = dnsmessage.RCodeServerFailure
	case !ok:
		m.RCode = dnsmessage.RCodeNameError
	case qq.Type == dnsmessage.TypeA:
		m.Answers = []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: qq.Name, Type: dnsmessage.TypeCNAME, Class: qq.Class},
				Body: &dnsmessage.CNAMEResource{CNAME: qq.Name}},
			{Header: dnsmessage.ResourceHeader{Name: qq.Name, Type: qq.Type, Class: qq.Class}, Body: &dnsmessage.AResource{A: a}},
		}
	}
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

func (f *fakeOwn) SearchDomains() []dnsname.FQDN { return f.search }
func (f *fakeOwn) HasUpstream(dnsname.FQDN) bool { return f.upstream }
func (f *fakeOwn) TailnetName(name dnsname.FQDN) bool {
	return slices.ContainsFunc(f.tailnet, func(s dnsname.FQDN) bool { return s.Contains(name) })
}

func (f *fakeOwn) took() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := slices.Clone(f.asked)
	f.asked = nil
	return out
}

// Every name goes to tailscaled's resolver, and its answer is the result.
func TestOwnResolver(t *testing.T) {
	ctx := t.Context()
	f := &fakeOwn{
		a:      map[string][4]byte{"web.corp.example.": {10, 1, 1, 1}, "printer.corp.example.": {10, 1, 1, 2}},
		fail:   map[string]bool{"down.example.": true},
		search: []dnsname.FQDN{"other.example.", "corp.example."},
	}
	d := &Dialer{}
	d.SetOwnResolver(f)

	ipps, err := d.userDialResolveAll(ctx, "tcp4", "WEB.corp.example.:80")
	if err != nil || !slices.Equal(ipps, []netip.AddrPort{netip.MustParseAddrPort("10.1.1.1:80")}) {
		t.Errorf("a split DNS name: %v, %v", ipps, err)
	}
	if got := f.took(); !slices.Equal(got, []string{"web.corp.example. TypeA"}) {
		t.Errorf("tcp4 asked %q", got)
	}
	if _, err := d.userDialResolveAll(ctx, "tcp", "web.corp.example:80"); err != nil {
		t.Error(err)
	}
	if got := f.took(); len(got) != 2 {
		t.Errorf("tcp asked %q, want A and AAAA", got)
	}
	// Asked as a UDP client, so that the forwarder does not race UDP and TCP
	// to the servers; a truncated answer is asked again over TCP.
	f.mu.Lock()
	families := f.families
	f.families = nil
	f.mu.Unlock()
	if slices.Contains(families, "tcp") || len(families) == 0 {
		t.Errorf("asked as %q, want udp", families)
	}
	f.truncate = true
	if ipps, err := d.userDialResolveAll(ctx, "tcp4", "web.corp.example:80"); err != nil || len(ipps) != 1 {
		t.Errorf("after TC: %v, %v", ipps, err)
	}
	f.mu.Lock()
	families = f.families
	f.families = nil
	f.mu.Unlock()
	if !slices.Equal(families, []string{"udp", "tcp"}) {
		t.Errorf("after TC asked as %q", families)
	}
	f.truncate = false
	f.took()

	// The tailnet's search domains, in order, then the name itself; never the
	// system's.
	ipps, err = d.userDialResolveAll(ctx, "tcp4", "printer:631")
	if err != nil || ipps[0] != netip.MustParseAddrPort("10.1.1.2:631") {
		t.Errorf("a short name: %v, %v", ipps, err)
	}
	if got := f.took(); !slices.Equal(got, []string{"printer.other.example. TypeA", "printer.corp.example. TypeA"}) {
		t.Errorf("a short name asked %q", got)
	}
	if _, err := d.userDialResolveAll(ctx, "tcp4", "printer.:631"); err == nil {
		t.Error("a name with a dot at the end got a search domain")
	}
	f.took()

	// Failures keep their reason, and nobody else is asked.
	_, err = d.userDialResolveAll(ctx, "tcp4", "gone.example:80")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound || dnsErr.Name != "gone.example" || !strings.Contains(err.Error(), "tailscaled") {
		t.Errorf("NXDOMAIN: %v", err)
	}
	_, err = d.userDialResolveAll(ctx, "tcp4", "down.example:80")
	if !errors.As(err, &dnsErr) || dnsErr.IsNotFound || !strings.Contains(err.Error(), "no DNS server for this name") {
		t.Errorf("SERVFAIL without a server: %v", err)
	}
	f.upstream = true
	if _, err = d.userDialResolveAll(ctx, "tcp4", "down.example:80"); err == nil || !strings.Contains(err.Error(), "failed (SERVFAIL)") {
		t.Errorf("SERVFAIL of a server: %v", err)
	}
	if _, err := d.UserDial(ctx, "tcp", "gone.example:80"); err == nil {
		t.Error("UserDial dialed a name that has no address")
	}

	// IP addresses and localhost are not looked up.
	f.took()
	for _, addr := range []string{"192.0.2.1:80", "localhost:80", "[::1]:80"} {
		if _, err := d.userDialResolveAll(ctx, "tcp", addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if got := f.took(); len(got) != 0 {
		t.Errorf("asked %q", got)
	}
}

// The kill switch refuses the name before any question, as without the patch.
func TestOwnResolverKillSwitch(t *testing.T) {
	f := &fakeOwn{a: map[string][4]byte{"name.example.": {192, 0, 2, 9}}}
	g := &ExitGuard{}
	g.SetPrefs(true, false)
	g.SetRoutes(routedOnly(), up(false))
	d := &Dialer{ExitGuard: g}
	d.SetOwnResolver(f)
	if _, err := d.userDialResolveAll(t.Context(), "tcp4", "name.example:80"); !errors.Is(err, ErrExitGuard) {
		t.Errorf("got %v, want ErrExitGuard", err)
	}
	if got := f.took(); len(got) != 0 {
		t.Errorf("asked %q", got)
	}
	g.SetRoutes(routedOnly(), up(true))
	if _, err := d.userDialResolveAll(t.Context(), "tcp4", "name.example:80"); err != nil {
		t.Errorf("with the exit node: %v", err)
	}
}

// With a DoH server for the proxies, the tailnet's names still go to
// tailscaled's resolver, the others to that server, which is reached through
// UserDial, its own name through tailscaled's resolver only.
func TestProxyDoH(t *testing.T) {
	ctx := t.Context()
	doh := &fakeOwn{a: map[string][4]byte{"site.example.": {192, 0, 2, 80}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.Header.Get("Content-Type") != dohMessageType {
			http.Error(w, "bad", 400)
			return
		}
		w.Header().Set("Content-Type", dohMessageType)
		w.Write(doh.answer(q))
	}))
	defer srv.Close()
	own := &fakeOwn{
		a:       map[string][4]byte{"web.corp.example.": {10, 1, 1, 1}, "dns.doh.example.": {127, 0, 0, 1}},
		tailnet: []dnsname.FQDN{"corp.example."},
	}
	var dialed []netip.AddrPort
	// As if the DoH server were in the tailnet: then netstack dials it.
	d := &Dialer{
		UseNetstackForIP: func(ip netip.Addr) bool { return ip.IsLoopback() },
		NetstackDialTCP: func(ctx context.Context, ipp netip.AddrPort) (net.Conn, error) {
			dialed = append(dialed, ipp)
			var nd net.Dialer
			return nd.DialContext(ctx, "tcp", ipp.String())
		},
		NetstackDialUDP: func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errors.New("no UDP") },
	}
	d.SetOwnResolver(own)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	if err := d.SetProxyDoH("http://dns.doh.example:" + port + "/dns-query"); err != nil {
		t.Fatal(err)
	}
	ipps, err := d.userDialResolveAll(ctx, "tcp4", "site.example:443")
	if err != nil || ipps[0] != netip.MustParseAddrPort("192.0.2.80:443") {
		t.Fatalf("through DoH: %v, %v", ipps, err)
	}
	if got := own.took(); !slices.Equal(slices.Sorted(slices.Values(got)), []string{"dns.doh.example. TypeA", "dns.doh.example. TypeAAAA"}) {
		t.Errorf("tailscaled's resolver was asked %q, want only the DoH server's name", got)
	}
	if got := doh.took(); !slices.Equal(got, []string{"site.example. TypeA"}) {
		t.Errorf("the DoH server was asked %q", got)
	}
	if len(dialed) == 0 || dialed[0].Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("the DoH server was not dialed through UserDial: %v", dialed)
	}
	if _, err := d.userDialResolveAll(ctx, "tcp4", "web.corp.example:80"); err != nil {
		t.Error(err)
	}
	if got := doh.took(); len(got) != 0 {
		t.Errorf("a tailnet name went to the DoH server: %q", got)
	}
	_, err = d.userDialResolveAll(ctx, "tcp4", "gone.example:80")
	if err == nil || !strings.Contains(err.Error(), "DNS-over-HTTPS server") {
		t.Errorf("NXDOMAIN of the DoH server: %v", err)
	}
	srv.Close()
	if _, err := d.userDialResolveAll(ctx, "tcp4", "site.example:80"); err == nil || !strings.Contains(err.Error(), "DNS-over-HTTPS") {
		t.Errorf("a DoH server that is gone: %v", err)
	}
	if got := own.took(); slices.Contains(got, "site.example. TypeA") {
		t.Errorf("tailscaled's resolver was asked instead: %q", got)
	}

	for _, bad := range []string{"dns.example/dns-query", "ftp://dns.example", "https://", "https://u:p@dns.example/", "https://dns.example/?x=1"} {
		if err := d.SetProxyDoH(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

// With the kill switch, a public name is still asked of the account's DNS
// server in a network that the user allowed directly, as in TestExitAllowNames;
// other names go to tailscaled's resolver.
func TestOwnResolverAllowedServer(t *testing.T) {
	const name = "name.example"
	for _, routeUp := range []bool{true, false} {
		f := &fakeOwn{a: map[string][4]byte{name + ".": {192, 0, 2, 9}, "other.example.": {192, 0, 2, 10}}}
		g := allowGuard()
		g.Resolvers = []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr(allowedLAN), 53)}
		routed := func(netip.Addr) bool { return routeUp }
		g.SetRoutes(routed, up(routeUp))
		g.SetPublicName(func(n string) bool { return n == name })
		g.SetPrefs(true, false)
		d, _ := recorder(g, routed)
		var direct int
		d.SetSystemDialerForTest(func(_ context.Context, _, addr string) (net.Conn, error) {
			direct++
			client, srv := net.Pipe()
			go answerDNSWith(t, srv, dnsmessage.RCodeSuccess)
			return client, nil
		})
		d.SetOwnResolver(f)
		if _, err := d.userDialResolveAll(t.Context(), "tcp4", name+":80"); err != nil || direct == 0 {
			t.Errorf("route %v: %v, %d direct questions", routeUp, err, direct)
		}
		if got := f.took(); len(got) != 0 {
			t.Errorf("route %v: tailscaled's resolver was asked %q", routeUp, got)
		}
		if routeUp {
			if _, err := d.userDialResolveAll(t.Context(), "tcp4", "other.example:80"); err != nil {
				t.Errorf("another name: %v", err)
			}
			if got := f.took(); len(got) != 1 {
				t.Errorf("another name: tailscaled's resolver was asked %q", got)
			}
		}
	}
}

func TestNativeVPNResolver(t *testing.T) {
	if !buildfeatures.HasUseExitNode || !buildfeatures.HasPeerAPIClient {
		t.Skip("no exit DNS support")
	}
	d := &Dialer{}
	own := &fakeOwn{a: map[string][4]byte{"web.corp.example.": {10, 1, 1, 1}}}
	d.SetNativeVPNResolver(own)
	exit := &fakeOwn{a: map[string][4]byte{"web.corp.example.": {192, 0, 2, 42}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", dohMessageType)
		w.Write(exit.answer(q))
	}))
	defer srv.Close()
	d.peerClientOnce.Do(func() { d.peerClient = srv.Client() })
	for _, tc := range []struct{ url, want string }{
		{"", "10.1.1.1:80"}, {srv.URL, "192.0.2.42:80"}, {"", "10.1.1.1:80"},
	} {
		d.SetExitDNSDoH(tc.url)
		got, err := d.userDialResolveAll(t.Context(), "tcp4", "web.corp.example.:80")
		if err != nil || len(got) != 1 || got[0].String() != tc.want {
			t.Errorf("want %s, got %v, %v", tc.want, got, err)
		}
	}
}
