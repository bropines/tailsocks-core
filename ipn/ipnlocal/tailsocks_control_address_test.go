// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/control/controlclient"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/net/controladdr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/types/persist"
	"tailscale.com/util/must"
)

// The last address of the control server belongs to the profile. It is saved
// once a network map has come, and it survives neither a logout, confirmed or
// not, nor the end of the profile. (TailSocks desktop)
func TestControlAddressOfProfile(t *testing.T) {
	controladdr.Enable(func() bool { return true })
	defer controladdr.Enable(func() bool { return false })
	const host = "headscale.lan"
	for _, end := range []string{"logout", "failed logout", "deleted profile", "logged out at the start"} {
		t.Run(end, func(t *testing.T) {
			varRoot := t.TempDir()
			var cc controlclient.Client
			var address *controladdr.Store // the newest control client's
			b := newLocalBackendWithSysAndTestControl(t, false, tsd.NewSystem(), func(tb testing.TB, o controlclient.Options) controlclient.Client {
				address = o.ControlAddress
				mock := newClient(tb, o)
				if end == "failed logout" {
					cc = offlineControl{mock}
				} else {
					cc = mock
				}
				return cc
			})
			b.SetVarRoot(varRoot)
			has := func(s *controladdr.Store) bool {
				_, ok := s.Candidate(host)
				return ok
			}
			prefs := ipn.NewPrefs()
			prefs.ControlURL = "http://" + host + ":8080"
			must.Do(b.Start(ipn.Options{UpdatePrefs: prefs}))
			must.Get(b.EditPrefs(&ipn.MaskedPrefs{WantRunningSet: true, Prefs: ipn.Prefs{WantRunning: true}}))
			if address == nil || has(address) {
				t.Fatalf("a new account: %v", address)
			}
			server := netip.MustParseAddrPort("192.168.1.5:8080")
			address.Resolved(host, []netip.Addr{server.Addr()})
			address.Connected(net.TCPAddrFromAddrPort(server), key.NewMachine().Public())

			p := (&persist.Persist{
				PrivateNodeKey: key.NewNode(), NodeID: "n1",
				UserProfile: tailcfg.UserProfile{ID: 1, LoginName: "user@example.com"},
			}).View()
			b.SetControlClientStatus(cc, controlclient.Status{LoggedIn: true, Persist: p})
			id := b.CurrentProfile().ID()
			path := filepath.Join(varRoot, "profile-data", string(id), controladdr.FileName)
			saved := func() bool {
				_, err := os.Stat(path)
				return err == nil
			}
			if id == "" || saved() {
				t.Fatalf("profile %q: it was saved without a network map", id)
			}
			b.SetControlClientStatus(cc, controlclient.Status{LoggedIn: true, InMapPoll: true, Persist: p, NetMap: &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Name: "example.ts.net", User: 1, MachineAuthorized: true,
					Addresses: []netip.Prefix{netip.MustParsePrefix("100.2.3.4/32")},
				}).View(),
			}})
			if !saved() {
				t.Fatal("it was not saved")
			}

			// A tailscaled that starts again finds it, as long as it is
			// logged in.
			must.Do(b.Start(ipn.Options{}))
			if !has(address) {
				t.Fatal("it was not read")
			}
			old := address
			switch end {
			case "logout":
				must.Do(b.Logout(t.Context(), ipnauth.Self))
			case "failed logout":
				if err := b.Logout(t.Context(), ipnauth.Self); err == nil {
					t.Fatal("the logout did not fail, so this proves nothing")
				}
			case "deleted profile":
				must.Do(b.DeleteProfile(id))
			case "logged out at the start": // it ended in the middle of a logout
				must.Get(b.EditPrefs(&ipn.MaskedPrefs{LoggedOutSet: true, Prefs: ipn.Prefs{LoggedOut: true}}))
				must.Do(b.Start(ipn.Options{}))
			}
			if saved() || has(address) {
				t.Errorf("after it: saved %v, used %v", saved(), has(address))
			}
			if end == "failed logout" && has(old) {
				t.Error("the same control client goes on using it")
			}
			must.Do(b.Start(ipn.Options{}))
			if saved() || has(address) {
				t.Errorf("started again: saved %v, used %v", saved(), has(address))
			}
		})
	}
}
