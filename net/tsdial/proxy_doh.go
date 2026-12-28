// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

// TailSocks (patch 42-own-dns): a DNS-over-HTTPS
// server, such as AdGuard's, for the names that a user's connection gives
// through the proxies, except for the tailnet's names. It is reached as a
// user's connection is, through UserDial: through the exit node and under its
// kill switch, never around them. Its own name is looked up by tailscaled's
// resolver only.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

type proxyDoH struct {
	url string
	hc  *http.Client
}

// ParseProxyDoH checks the address of a DoH server: an http or https URL with
// a host, without a query or a fragment. Plain http is for servers in the
// tailnet or the LAN.
func ParseProxyDoH(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("the DNS-over-HTTPS address %q must start with https:// or http://", s)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("the DNS-over-HTTPS address %q must be a host and a path, without a password, query or fragment", s)
	}
	return u, nil
}

// SetProxyDoH sets the DoH server for the proxies' names; "" removes it. Only
// cmd/tailscaled calls it, with SetOwnResolver, before the proxies start.
func (d *Dialer) SetProxyDoH(s string) error {
	if s == "" {
		d.proxyDoH.Store(nil)
		return nil
	}
	u, err := ParseProxyDoH(s)
	if err != nil {
		return err
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.UserDial(context.WithValue(ctx, ownOnlyKey{}, true), network, addr)
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConnsPerHost: 4,
	}
	d.proxyDoH.Store(&proxyDoH{url: u.String(), hc: &http.Client{Transport: tr, Timeout: 10 * time.Second}})
	return nil
}

const dohMessageType = "application/dns-message"

func (p *proxyDoH) query(ctx context.Context, q []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", p.url, bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dohMessageType)
	req.Header.Set("Accept", dohMessageType)
	res, err := p.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("the server answered " + res.Status)
	}
	if ct := res.Header.Get("Content-Type"); ct != dohMessageType {
		return nil, fmt.Errorf("the server answered with %q, not %s", ct, dohMessageType)
	}
	return io.ReadAll(io.LimitReader(res.Body, 65535))
}
