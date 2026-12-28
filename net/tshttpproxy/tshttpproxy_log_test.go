// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tshttpproxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TailSocks: the log must not have the proxy's user name and password, in any
// form. Some proxies take a token as the user name, so that is secret too.

const (
	testUser     = "log-test-user@home"
	testPassword = "p:a/s@s%w?o#rd"
)

// captureLog returns what f logs.
func captureLog(t *testing.T, f func()) string {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	f()
	return buf.String()
}

func noCredentials(t *testing.T, logged, want string) {
	t.Helper()
	if !strings.Contains(logged, want) {
		t.Errorf("this checks nothing, the log has no %q: %s", want, logged)
	}
	header := base64.StdEncoding.EncodeToString([]byte(testUser + ":" + testPassword))
	escaped := strings.Split(url.UserPassword(testUser, testPassword).String(), ":")
	for _, secret := range append(escaped, testUser, testPassword, header[:8]) {
		if strings.Contains(logged, secret) {
			t.Errorf("the log has %q: %s", secret, logged)
		}
	}
}

func testProxyURL() *url.URL {
	return &url.URL{Scheme: "http", User: url.UserPassword(testUser, testPassword), Host: "proxy.invalid:3128"}
}

func TestLogProxyURL(t *testing.T) {
	mu.Lock()
	oldFunc, oldConfig := proxyFunc, config
	proxyFunc = func(*url.URL) (*url.URL, error) { return testProxyURL(), nil }
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		proxyFunc, config = oldFunc, oldConfig // the config is made beside it
	})
	req, err := http.NewRequest("GET", "https://control.invalid/key", nil)
	if err != nil {
		t.Fatal(err)
	}
	var got *url.URL
	logged := captureLog(t, func() { got, err = ProxyFromEnvironment(req) })
	if err != nil || got == nil || got.String() != testProxyURL().String() {
		t.Errorf("the proxy that is used: %v, %v", got, err)
	}
	noCredentials(t, logged, "proxy.invalid:3128")
}

func TestLogProxyConnect(t *testing.T) {
	tr := new(http.Transport)
	SetTransportGetProxyConnectHeader(tr)
	u := testProxyURL()
	header, err := tr.GetProxyConnectHeader(context.Background(), u, "control.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	if user, password, ok := (&http.Request{Header: http.Header{"Authorization": header[proxyAuthHeader]}}).BasicAuth(); !ok || user != testUser || password != testPassword {
		t.Errorf("the proxy would get %q, %q, %v", user, password, ok)
	}
	logged := captureLog(t, func() {
		req := &http.Request{Host: "control.invalid:443", Header: header}
		if err := tr.OnProxyConnectResponse(context.Background(), u, req, &http.Response{Status: "407 Proxy Authentication Required"}); err != nil {
			t.Error(err)
		}
	})
	noCredentials(t, logged, "407 Proxy Authentication Required")
	if !strings.Contains(logged, "proxy.invalid:3128") {
		t.Errorf("the log does not name the proxy: %s", logged)
	}
}

// The header of the system fails. That needs a URL without a user name, but it
// may still have a password.
func TestLogProxyAuthError(t *testing.T) {
	old := sysAuthHeader
	sysAuthHeader = func(*url.URL) (string, error) { return "", errors.New("no ticket") }
	t.Cleanup(func() { sysAuthHeader = old })
	tr := new(http.Transport)
	SetTransportGetProxyConnectHeader(tr)
	u := testProxyURL()
	u.User = url.UserPassword("", testPassword)
	logged := captureLog(t, func() { tr.GetProxyConnectHeader(context.Background(), u, "control.invalid:443") })
	noCredentials(t, logged, "no ticket")
}
