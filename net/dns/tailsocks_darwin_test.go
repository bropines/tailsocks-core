// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/util/dnsname"
)

// The files and the scutil key of the official tailscaled must stay. Every
// start of tailscaled removes its own, also the start of a proxy.
func TestOfficialDNSStays(t *testing.T) {
	const (
		officialKey  = "FF457792-79C0-4A25-8392-D875BBEACCA6"
		officialFile = "# Added by tailscaled\nnameserver 100.100.100.100\n"
	)
	c := newTestConfigurator(t)
	var scripts []string
	c.runScutil = func(s string) (string, error) {
		scripts = append(scripts, s)
		return "", nil
	}
	official := []string{"official.ts.net", "search.tailscale"}
	for _, name := range official {
		if err := os.WriteFile(filepath.Join(c.resolverDir, name), []byte(officialFile), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	server := []netip.Addr{netip.MustParseAddr("100.100.100.100")}
	split := OSConfig{
		Nameservers:   server,
		MatchDomains:  []dnsname.FQDN{"ours.ts.net."},
		SearchDomains: []dnsname.FQDN{"ours.ts.net."},
	}
	for _, cfg := range []OSConfig{split, {Nameservers: server}, split} {
		if err := c.SetDNS(cfg); err != nil {
			t.Fatal(err)
		}
	}
	ours := []string{filepath.Join(c.resolverDir, "ours.ts.net"), filepath.Join(c.resolverDir, "search.tailsocks")}
	for _, name := range ours {
		if !fileExists(name) {
			t.Errorf("control: %s was not written", name)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range ours {
		if fileExists(name) {
			t.Errorf("our %s stayed", name)
		}
	}
	for _, name := range official {
		b, err := os.ReadFile(filepath.Join(c.resolverDir, name))
		if err != nil || string(b) != officialFile {
			t.Errorf("the official %s changed: %q, %v", name, b, err)
		}
	}
	all := strings.Join(scripts, "")
	if strings.Contains(all, officialKey) || !strings.Contains(all, "set "+macOSGlobalDNSKey) || !strings.Contains(all, "remove "+macOSGlobalDNSKey) {
		t.Errorf("unexpected scutil scripts:\n%s", all)
	}
}
