// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

// TailSocks (patch 42-own-dns): in userspace-networking
// mode a name that a user's connection gives, such as through the SOCKS5 or
// HTTP proxy, is looked up by tailscaled's own resolver, the one behind
// 100.100.100.100: MagicDNS, split DNS, the exit node's DNS and the configured
// servers. Upstream asks the system's resolver for every name that is not a
// device's, so split DNS names failed and the names went to whatever the
// system uses, another VPN's DNS or the ISP. If tailscaled's resolver has no
// answer, the connection fails with its reason: the system is never asked.

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/util/dnsname"
)

// OwnResolver is tailscaled's resolver, a *dns.Manager.
type OwnResolver interface {
	// Query answers a DNS message as 100.100.100.100 does.
	Query(ctx context.Context, bs []byte, family string, from netip.AddrPort) ([]byte, error)
	// SearchDomains are the tailnet's, in its order.
	SearchDomains() []dnsname.FQDN
	// HasUpstream reports whether a server would be asked for name.
	HasUpstream(name dnsname.FQDN) bool
	// TailnetName reports whether name is the tailnet's: one of its records,
	// or under one of its domains or split DNS routes.
	TailnetName(name dnsname.FQDN) bool
}

type proxyResolver struct {
	resolver      OwnResolver
	preferExitDNS bool
}

// SetNativeVPNResolver preserves the explicit exit-node DoH path on Android.
// In particular, when AcceptDNS is off, the manager only has the fallback
// servers and would otherwise take precedence over the exit node.
func (d *Dialer) SetNativeVPNResolver(r OwnResolver) {
	if r == nil {
		d.ownDNS.Store(nil)
		return
	}
	d.ownDNS.Store(&proxyResolver{resolver: r, preferExitDNS: true})
}

// SetOwnResolver makes UserDial look names up with r instead of the system's
// resolver. Only cmd/tailscaled calls it, in userspace-networking mode, before
// the proxies start.
func (d *Dialer) SetOwnResolver(r OwnResolver) {
	if r == nil {
		d.ownDNS.Store(nil)
		return
	}
	d.ownDNS.Store(&proxyResolver{resolver: r})
}

// asksAllowedResolver reports whether the kill switch asks a DNS server in a
// network that the user allowed directly for host, a public name: then that
// choice stands, as before this patch (see allowResolverDial). It is one of
// the account's own servers, never the system's resolver.
func (g *ExitGuard) asksAllowedResolver(host string) bool {
	return g.Enforcing() && len(g.allowedResolvers(host)) > 0
}

// ownResolverName is how errors name it.
const ownResolverName = "tailscaled's resolver (100.100.100.100)"

// ownQueryFrom is the client address that LocalBackend.QueryDNS uses too.
var ownQueryFrom = netip.MustParseAddrPort("127.0.0.1:0")

// lookupOwn looks host up with r. A name without a dot is first tried with
// each of the tailnet's search domains, as a system with the tailnet's DNS
// would; the system's own search domains are never added.
func (d *Dialer) lookupOwn(ctx context.Context, r OwnResolver, network, host string, port uint16) ([]netip.AddrPort, error) {
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "" {
		return nil, &net.DNSError{Err: "empty name", Name: host, Server: ownResolverName, IsNotFound: true}
	}
	var names []string
	if !strings.Contains(name, ".") && !strings.HasSuffix(host, ".") {
		for _, sd := range r.SearchDomains() {
			names = append(names, name+"."+sd.WithTrailingDot())
		}
	}
	names = append(names, name+".")
	var last error
	for _, fqdn := range names {
		send, server := d.ownSender(ctx, r, fqdn)
		ips, err := lookupOwnName(ctx, send, server, ipNetOfNetwork(network), fqdn)
		if err == nil {
			out := make([]netip.AddrPort, 0, len(ips))
			for _, ip := range ips {
				out = append(out, netip.AddrPortFrom(ip, port))
			}
			return out, nil
		}
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound || last == nil {
			last = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	if dnsErr := (*net.DNSError)(nil); errors.As(last, &dnsErr) {
		dnsErr.Name = host
	}
	return nil, last
}

// lookupOwnName asks for the A and AAAA records of fqdn, as the family allows.
func lookupOwnName(ctx context.Context, send ownSend, server, family, fqdn string) ([]netip.Addr, error) {
	var types []dnsmessage.Type
	if family != "ip6" {
		types = append(types, dnsmessage.TypeA)
	}
	if family != "ip4" {
		types = append(types, dnsmessage.TypeAAAA)
	}
	ips := make([][]netip.Addr, len(types))
	errs := make([]error, len(types))
	var wg sync.WaitGroup
	for i, typ := range types {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ips[i], errs[i] = queryOwn(ctx, send, server, fqdn, typ)
		}()
	}
	wg.Wait()
	var out []netip.Addr
	for _, list := range ips {
		out = append(out, list...) // IPv4 first
	}
	if len(out) > 0 {
		return out, nil
	}
	// A failure says more than "not found" for the other type.
	for _, err := range errs {
		var dnsErr *net.DNSError
		if err != nil && (!errors.As(err, &dnsErr) || !dnsErr.IsNotFound) {
			return nil, err
		}
	}
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return nil, &net.DNSError{Err: "no such host", Name: fqdn, Server: server, IsNotFound: true}
}

// queryOwn asks r one question and returns the addresses of that type in the
// answer.
func queryOwn(ctx context.Context, send ownSend, server, fqdn string, typ dnsmessage.Type) ([]netip.Addr, error) {
	n, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil, &net.DNSError{Err: "invalid name: " + err.Error(), Name: fqdn, Server: server, IsNotFound: true}
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(rand.IntN(1 << 16)), RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: n, Type: typ, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		return nil, err
	}
	res, failure, err := send(ctx, q)
	if err != nil {
		return nil, &net.DNSError{Err: err.Error(), Name: fqdn, Server: server,
			IsTimeout: errors.Is(err, context.DeadlineExceeded), IsTemporary: true}
	}
	var p dnsmessage.Parser
	h, err := p.Start(res)
	if err != nil {
		return nil, &net.DNSError{Err: "bad answer: " + err.Error(), Name: fqdn, Server: server}
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, &net.DNSError{Err: "no such host", Name: fqdn, Server: server, IsNotFound: true}
	default:
		msg := "server misbehaving (" + h.RCode.String() + ")"
		if h.RCode == dnsmessage.RCodeServerFailure && failure != nil {
			msg = failure(fqdn)
		}
		return nil, &net.DNSError{Err: msg, Name: fqdn, Server: server, IsTemporary: true}
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, &net.DNSError{Err: "bad answer: " + err.Error(), Name: fqdn, Server: server}
	}
	var out []netip.Addr
	for {
		rh, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return nil, &net.DNSError{Err: "bad answer: " + err.Error(), Name: fqdn, Server: server}
		}
		switch {
		case rh.Type == dnsmessage.TypeA && typ == dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				return nil, fmt.Errorf("bad answer for %s: %w", fqdn, err)
			}
			out = append(out, netip.AddrFrom4(a.A))
		case rh.Type == dnsmessage.TypeAAAA && typ == dnsmessage.TypeAAAA:
			a, err := p.AAAAResource()
			if err != nil {
				return nil, fmt.Errorf("bad answer for %s: %w", fqdn, err)
			}
			out = append(out, netip.AddrFrom16(a.AAAA).Unmap())
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, fmt.Errorf("bad answer for %s: %w", fqdn, err)
			}
		}
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: fqdn, Server: server, IsNotFound: true}
	}
	return out, nil
}

// ownSend sends a DNS message and returns the answer. failure, if not nil,
// explains a SERVFAIL for a name.
type ownSend func(ctx context.Context, q []byte) (res []byte, failure func(fqdn string) string, err error)

// ownOnlyKey marks a lookup that only tailscaled's resolver may answer: that
// of the DoH server itself.
type ownOnlyKey struct{}

// ownSender returns how fqdn is asked, and the name of that server. The
// tailnet's names always go to tailscaled's resolver; others go to the DoH
// server for the proxies, if one is set.
func (d *Dialer) ownSender(ctx context.Context, r OwnResolver, fqdn string) (ownSend, string) {
	if doh := d.proxyDoH.Load(); doh != nil && ctx.Value(ownOnlyKey{}) == nil {
		if fq, err := dnsname.ToFQDN(fqdn); err != nil || !r.TailnetName(fq) {
			return func(ctx context.Context, q []byte) ([]byte, func(string) string, error) {
				res, err := doh.query(ctx, q)
				return res, nil, err
			}, "the DNS-over-HTTPS server " + doh.url
		}
	}
	return func(ctx context.Context, q []byte) ([]byte, func(string) string, error) {
		// As a UDP client: the forwarder then asks over UDP first, and over
		// TCP only later or for a truncated answer, which is asked again here
		// over TCP. As a TCP client it would ask both at once.
		res, err := r.Query(ctx, q, "udp", ownQueryFrom)
		if err == nil && len(res) > 2 && res[2]&0x02 != 0 { // TC
			res, err = r.Query(ctx, q, "tcp", ownQueryFrom)
		}
		return res, func(fqdn string) string {
			if fq, err := dnsname.ToFQDN(fqdn); err == nil && !r.HasUpstream(fq) {
				return "no DNS server for this name: the tailnet has none, and no others are set"
			}
			return "the DNS servers for this name failed (SERVFAIL)"
		}, err
	}, ownResolverName
}
