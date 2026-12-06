// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package derphttp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"tailscale.com/feature"
	"tailscale.com/tailcfg"
)

// TestProxyErrorHasNoPassword checks that the password of the proxy is not in
// the error when the proxy refuses, which goes into the log, nor in the log
// itself. (TailSocks)
func TestProxyErrorHasNoPassword(t *testing.T) {
	t.Cleanup(feature.HookProxyGetAuthHeader.SetForTest(func(*url.URL) (string, error) {
		return "", errors.New("no ticket")
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
		}
	}()

	var logged strings.Builder
	c := &Client{logf: func(format string, args ...any) { fmt.Fprintf(&logged, format+"\n", args...) }}
	u := &url.URL{Scheme: "http", User: url.UserPassword("log-test-user", "p@ss"), Host: ln.Addr().String()}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := c.dialNodeUsingProxy(ctx, &tailcfg.DERPNode{HostName: "derp.invalid"}, u)
	if err == nil {
		conn.Close()
		t.Fatal("the proxy refused, but there is a connection")
	}
	for _, want := range []string{"407", u.Host} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q: %v", want, err)
		}
	}
	if !strings.Contains(logged.String(), "no ticket") {
		t.Errorf("this checks less than it should, the log: %s", logged.String())
	}
	for _, secret := range []string{"log-test-user", "p%40ss", "p@ss"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the error has %q: %v", secret, err)
		}
		if strings.Contains(logged.String(), secret) {
			t.Errorf("the log has %q: %s", secret, logged.String())
		}
	}
}
