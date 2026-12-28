// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"tailscale.com/types/logger"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/winutil"
)

const (
	testOfficialBase = `SOFTWARE\Tailscale IPN`
	testOtherRuleID  = `{0D6B9C1E-4B1C-4E0C-9D0B-6A5D1B0E7F11}` // another VPN's
)

// testNRPT moves all keys of the NRPT and our list below a new key of the
// current user, so that nothing of the real NRPT is read or changed. No
// administrator is needed.
func testNRPT(t *testing.T) {
	t.Helper()
	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	path := `Software\TailSocks-Test-` + guid.String()
	root, existed, err := registry.CreateKey(registry.CURRENT_USER, path, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	if existed {
		root.Close()
		t.Fatalf("HKCU\\%s exists already", path)
	}
	old := nrptRoot
	nrptRoot = root
	t.Cleanup(func() {
		nrptRoot = old
		root.Close()
		if err := deleteTestTree(registry.CURRENT_USER, path); err != nil {
			t.Errorf("deleting the test key: %v", err)
		}
	})
}

func deleteTestTree(root registry.Key, path string) error {
	key, err := registry.OpenKey(root, path, registry.READ)
	if err != nil {
		return err
	}
	names, err := key.ReadSubKeyNames(-1)
	key.Close()
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := deleteTestTree(root, path+`\`+name); err != nil {
			return err
		}
	}
	return registry.DeleteKey(root, path)
}

// foreignRules writes rules of the official client, with its old shared ID and
// with its list, and of another VPN. The returned check tells whether each of
// them still has the same values.
func foreignRules(t *testing.T, bases ...string) (check func(when string)) {
	t.Helper()
	const domain, server = ".official.example", "192.0.2.53"
	var paths []string
	for _, base := range bases {
		for _, id := range []string{nrptSingleRuleID, testOtherRuleID} {
			path := base + `\` + id
			key, _, err := registry.CreateKey(nrptRoot, path, registry.SET_VALUE)
			if err != nil {
				t.Fatal(err)
			}
			err = writeNRPTValues(key, server, []string{domain})
			key.Close()
			if err != nil {
				t.Fatal(err)
			}
			paths = append(paths, path)
		}
	}
	list := []string{nrptSingleRuleID}
	key, _, err := registry.CreateKey(nrptRoot, testOfficialBase, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	err = key.SetStringsValue(nrptRuleIDValueName, list)
	key.Close()
	if err != nil {
		t.Fatal(err)
	}
	return func(when string) {
		t.Helper()
		for _, path := range paths {
			key, err := registry.OpenKey(nrptRoot, path, registry.QUERY_VALUE)
			if err != nil {
				t.Errorf("%s: somebody else's rule %s: %v", when, path, err)
				continue
			}
			servers, doms, err := readNRPTValues(key)
			key.Close()
			if err != nil || servers != server || !slices.Equal(doms, []string{domain}) {
				t.Errorf("%s: somebody else's rule %s changed: %q, %q, %v", when, path, servers, doms, err)
			}
		}
		key, err := registry.OpenKey(nrptRoot, testOfficialBase, registry.QUERY_VALUE)
		if err != nil {
			t.Errorf("%s: the official client's key: %v", when, err)
			return
		}
		defer key.Close()
		if got, _, err := key.GetStringsValue(nrptRuleIDValueName); err != nil || !slices.Equal(got, list) {
			t.Errorf("%s: the official client's list changed: %q, %v", when, got, err)
		}
	}
}

func ruleExists(t *testing.T, base, id string) bool {
	t.Helper()
	key, err := registry.OpenKey(nrptRoot, base+`\`+id, registry.QUERY_VALUE)
	if err == registry.ErrNotExist {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	key.Close()
	return true
}

// writeOwnRules writes n rules the way a running tailscaled does. A crash
// leaves exactly this: the rules and the list, but no adapter.
func writeOwnRules(t *testing.T, n int) (ids []string) {
	t.Helper()
	db := &nrptRuleDatabase{logf: t.Logf}
	db.detectWriteAsGP()
	var domains []dnsname.FQDN
	for i := range (n-1)*nrptMaxDomainsPerRule + 1 {
		domains = append(domains, dnsname.FQDN(fmt.Sprintf("d%d.example.", i)))
	}
	if err := db.WriteSplitDNSConfig([]string{"100.100.100.100"}, domains); err != nil {
		t.Fatal(err)
	}
	ids, err := savedRuleIDs()
	if err != nil || len(ids) != n {
		t.Fatalf("control: the list is %q, %v; want %d IDs", ids, err, n)
	}
	for _, id := range ids {
		if strings.EqualFold(id, nrptSingleRuleID) {
			t.Fatal("our rule has the official client's ID")
		}
		if !ruleExists(t, nrptBaseLocal, id) {
			t.Fatalf("control: our rule %s was not written", id)
		}
		if db.writeAsGP && !ruleExists(t, nrptBaseGP, id) {
			t.Fatalf("control: our group policy rule %s was not written", id)
		}
	}
	return ids
}

func TestOnlyOwnRulesChange(t *testing.T) {
	for name, bases := range map[string][]string{
		"local": {nrptBaseLocal},
		"GP":    {nrptBaseLocal, nrptBaseGP},
	} {
		t.Run(name, func(t *testing.T) {
			testNRPT(t)
			check := foreignRules(t, bases...)

			db := &nrptRuleDatabase{logf: t.Logf}
			if err := db.DelAllRuleKeys(); err != nil {
				t.Fatal(err)
			}
			check("without rules of our own")

			ids := writeOwnRules(t, 2)
			check("with our rules")
			if got := writeOwnRules(t, 1); got[0] != ids[0] || ruleExists(t, nrptBaseLocal, ids[1]) {
				t.Errorf("one rule instead of two: %q, before %q", got, ids)
			}
			check("with one rule")

			if err := db.DelAllRuleKeys(); err != nil {
				t.Fatal(err)
			}
			for _, base := range []string{nrptBaseLocal, nrptBaseGP} {
				if ruleExists(t, base, ids[0]) {
					t.Errorf("our rule stayed in %s", base)
				}
			}
			if got, err := savedRuleIDs(); got != nil || err != nil {
				t.Errorf("our list stayed: %q, %v", got, err)
			}
			check("after our rules were removed")
		})
	}
}

// An unreadable list must not become an empty one: nothing could find our
// rules after that.
func TestUnreadableListStays(t *testing.T) {
	testNRPT(t)
	ids := writeOwnRules(t, 1)
	breakList(t)

	db := &nrptRuleDatabase{logf: t.Logf, ruleIDs: ids}
	if err := db.DelAllRuleKeys(); err == nil {
		t.Error("DelAllRuleKeys: no error")
	}
	if err := db.WriteSplitDNSConfig([]string{"100.100.100.100"}, []dnsname.FQDN{"."}); err == nil {
		t.Error("WriteSplitDNSConfig: no error")
	}
	if _, err := savedRuleIDs(); err == nil {
		t.Error("the list was overwritten")
	}
	if !ruleExists(t, nrptBaseLocal, ids[0]) {
		t.Error("the rule is gone")
	}
}

// breakList gives our list a wrong type, so that reading it fails.
func breakList(t *testing.T) {
	t.Helper()
	key, err := registry.OpenKey(nrptRoot, winutil.RegBase, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	if err := key.SetDWordValue(nrptRuleIDValueName, 1); err != nil {
		t.Fatal(err)
	}
}

func TestOfficialHostsSectionStays(t *testing.T) {
	official := "# TailscaleHostsSectionStart\r\n192.0.2.1 official\r\n# TailscaleHostsSectionEnd\r\n"
	host := []*HostEntry{{Addr: netip.MustParseAddr("192.0.2.2"), Hosts: []string{"ours"}}}
	with, err := setTailscaleHosts(logger.Discard, []byte(official), host)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(with, []byte(official)) || !bytes.Contains(with, []byte("192.0.2.2 ours")) {
		t.Errorf("with our section: %q", with)
	}
	without, err := setTailscaleHosts(logger.Discard, with, nil)
	if err != nil || string(without) != official {
		t.Errorf("without our section: %q, %v", without, err)
	}
}
