// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tshttpproxy

import (
	"net/http"
	"net/url"
	"testing"

	"golang.org/x/net/http/httpproxy"
	"tailscale.com/envknob"
)

// With TS_NO_SYSTEM_PROXY=1 the system's proxy is never asked, and an
// explicit proxy still works. Without it (the control) the system's is used.
func TestNoSystemProxy(t *testing.T) {
	oldSys := sysProxyFromEnv
	mu.Lock()
	oldConfig, oldFunc := config, proxyFunc
	mu.Unlock()
	oldKnob := envknob.String("TS_NO_SYSTEM_PROXY")
	t.Cleanup(func() {
		sysProxyFromEnv = oldSys
		mu.Lock()
		config, proxyFunc = oldConfig, oldFunc
		mu.Unlock()
		envknob.Setenv("TS_NO_SYSTEM_PROXY", oldKnob)
	})
	asked := 0
	sysProxyFromEnv = func(*http.Request) (*url.URL, error) {
		asked++
		return url.Parse("http://192.0.2.1:8080")
	}
	explicit := ""
	mu.Lock()
	config = &httpproxy.Config{}
	proxyFunc = func(*url.URL) (*url.URL, error) {
		if explicit == "" {
			return nil, nil
		}
		return url.Parse(explicit)
	}
	mu.Unlock()
	req := &http.Request{URL: &url.URL{Scheme: "https", Host: "control.example"}}

	for _, tt := range []struct {
		off, explicit string
		want          string
		asked         int
	}{
		{off: "", want: "http://192.0.2.1:8080", asked: 1},
		{off: "1", want: "", asked: 0},
		{off: "1", explicit: "http://127.0.0.1:3128", want: "http://127.0.0.1:3128", asked: 0},
	} {
		envknob.Setenv("TS_NO_SYSTEM_PROXY", tt.off)
		explicit, asked = tt.explicit, 0
		got, err := ProxyFromEnvironment(req)
		s := ""
		if got != nil {
			s = got.String()
		}
		if err != nil || s != tt.want || asked != tt.asked {
			t.Errorf("TS_NO_SYSTEM_PROXY=%q, explicit %q: %q, %v, the system asked %d times; want %q, %d", tt.off, tt.explicit, s, err, asked, tt.want, tt.asked)
		}
	}
}
