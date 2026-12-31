// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindTailsocksConfigPath(t *testing.T) {
	t.Setenv("TAILSOCKS_CONFIG", "/env/config.json")

	tests := []struct {
		name string
		argv []string
		want string
	}{
		{"env fallback", nil, "/env/config.json"},
		{"double dash equals", []string{"--tailsocks-config=/a.json"}, "/a.json"},
		{"single dash equals", []string{"-tailsocks-config=/b.json"}, "/b.json"},
		{"double dash separate", []string{"--tun=userspace-networking", "--tailsocks-config", "/c.json"}, "/c.json"},
		{"single dash separate", []string{"-tailsocks-config", "/d.json"}, "/d.json"},
		{"stop at double dash", []string{"--", "--tailsocks-config=/ignored.json"}, "/env/config.json"},
		{"missing separate value falls through", []string{"--tailsocks-config"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := findTailsocksConfigPath(tt.argv); got != tt.want {
				t.Errorf("findTailsocksConfigPath(%v) = %q, want %q", tt.argv, got, tt.want)
			}
		})
	}
}

func TestLoadTailsocksStartupConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "tailsocks.json")
	content := `{
		"stateDir": "/tmp/ts-state",
		"socket": "/tmp/ts.sock",
		"tun": "userspace-networking",
		"socks5Server": "127.0.0.1:1080",
		"httpProxy": "127.0.0.1:8080",
		"env": {
			"TAILSOCKS_TEST_UNSET": "from-config",
			"TAILSOCKS_TEST_SET": "from-config",
			"": "ignored"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TAILSOCKS_TEST_SET", "from-env")
	os.Unsetenv("TAILSOCKS_TEST_UNSET")
	t.Cleanup(func() { os.Unsetenv("TAILSOCKS_TEST_UNSET") })

	cfg, err := loadTailsocksStartupConfigFromArgs([]string{"--tailsocks-config=" + cfgPath})
	if err != nil {
		t.Fatalf("loadTailsocksStartupConfigFromArgs: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if got := os.Getenv("TAILSOCKS_TEST_UNSET"); got != "from-config" {
		t.Errorf("TAILSOCKS_TEST_UNSET = %q, want from-config", got)
	}
	if got := os.Getenv("TAILSOCKS_TEST_SET"); got != "from-env" {
		t.Errorf("TAILSOCKS_TEST_SET = %q, want from-env", got)
	}

	origArgs := args
	t.Cleanup(func() { args = origArgs })
	args.statedir = ""
	args.socketpath = "/default.sock"
	args.tunname = "tailscale0"
	args.socksAddr = ""
	args.httpProxyAddr = ""

	// Explicit CLI flags must take precedence over config file fields.
	args.tunname = "tailscale9"
	applyTailsocksStartupConfig(cfg, map[string]bool{"tun": true})
	if args.statedir != "/tmp/ts-state" {
		t.Errorf("statedir = %q, want /tmp/ts-state", args.statedir)
	}
	if args.socketpath != "/tmp/ts.sock" {
		t.Errorf("socketpath = %q, want /tmp/ts.sock", args.socketpath)
	}
	if args.tunname != "tailscale9" {
		t.Errorf("tunname = %q, want tailscale9 (CLI flag precedence)", args.tunname)
	}
	if args.socksAddr != "127.0.0.1:1080" {
		t.Errorf("socksAddr = %q, want 127.0.0.1:1080", args.socksAddr)
	}
	if args.httpProxyAddr != "127.0.0.1:8080" {
		t.Errorf("httpProxyAddr = %q, want 127.0.0.1:8080", args.httpProxyAddr)
	}
}

func TestLoadTailsocksStartupConfigErrorsAndAbsent(t *testing.T) {
	t.Setenv("TAILSOCKS_CONFIG", "")
	if cfg, err := loadTailsocksStartupConfigFromArgs(nil); cfg != nil || err != nil {
		t.Fatalf("absent config: (%v, %v), want (nil, nil)", cfg, err)
	}

	missing := filepath.Join(t.TempDir(), "missing.json")
	if _, err := loadTailsocksStartupConfigFromArgs([]string{"--tailsocks-config=" + missing}); err == nil {
		t.Fatal("expected error for missing config file")
	}

	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTailsocksStartupConfigFromArgs([]string{"--tailsocks-config=" + bad}); err == nil {
		t.Fatal("expected error for invalid JSON config file")
	}
}
