// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/control/controlhttp/controlhttpserver"
	"tailscale.com/hostinfo"
	"tailscale.com/net/controladdr"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus/eventbustest"
)

// The network's DNS is asked only after the last address has failed, for the
// key or for the Noise connection, and a server that it leads to must have
// the remembered key, also if its own key was known before. The answers to the
// server's pings that do not go through Noise check no key, so they get
// neither of the two, and also no connection that /key has made. No name is
// looked up outside this test, and it only connects to itself. (TailSocks
// desktop)
func TestControlLookup(t *testing.T) {
	serverPriv, rememberedPriv := key.NewMachine(), key.NewMachine()
	for _, tt := range []struct {
		name       string
		remembered key.MachinePublic
		sends      key.MachinePublic // as the answer to /key
		noise      bool              // the Noise connection works
		known      bool              // tailscaled has the server's key already
		failed     bool              // the last address has failed before
		wantAsked  int32             // after one and two logins
		wantAsked2 int32
		wantErr    string // of the first
		wantData   bool   // the server got anything inside Noise
	}{
		{"the key cannot be fetched", serverPriv.Public(), key.MachinePublic{}, false, false, false, 0, 1, "", false},
		{"Noise fails", serverPriv.Public(), serverPriv.Public(), false, false, false, 0, 1, "", false},
		{"another key is sent", rememberedPriv.Public(), serverPriv.Public(), true, false, true, 1, 1, "another key", false},
		{"another key was known", rememberedPriv.Public(), serverPriv.Public(), true, true, true, 1, 1, "another key", false},
		{"the remembered key", serverPriv.Public(), serverPriv.Public(), true, false, true, 1, 1, "", true},
		{"the last address works", serverPriv.Public(), serverPriv.Public(), true, false, false, 0, 0, "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gotData atomic.Bool
			var gotPings atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/ping":
					gotPings.Add(1)
				case r.URL.Path == "/key" && !tt.sends.IsZero():
					json.NewEncoder(w).Encode(tailcfg.OverTLSPublicKeyResponse{PublicKey: tt.sends, LegacyPublicKey: tt.sends})
				case r.URL.Path == "/ts2021" && tt.noise:
					c, err := controlhttpserver.AcceptHTTP(r.Context(), w, r, serverPriv, nil)
					if err != nil {
						return
					}
					defer c.Close()
					c.SetReadDeadline(time.Now().Add(5 * time.Second))
					if n, _ := c.Read(make([]byte, 1)); n > 0 {
						gotData.Store(true)
					}
				default:
					http.Error(w, "test", http.StatusTeapot)
				}
			}))
			defer srv.Close()
			_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
			const host = "control.invalid"
			url := "http://" + net.JoinHostPort(host, port)

			loopback := netip.MustParseAddr("127.0.0.1")
			var asked atomic.Int32
			controladdr.Enable(func() bool { return true })
			defer controladdr.Enable(func() bool { return false })
			controladdr.EnableLookup(func() (on, ready bool) { return true, true },
				func(_ context.Context, profile string) (string, []netip.Addr, error) {
					asked.Add(1)
					if profile != "ab12" {
						t.Errorf("asked for the profile %q", profile)
					}
					return url, []netip.Addr{loopback}, nil
				})
			defer controladdr.EnableLookup(nil, nil)
			controladdr.UsableForTest = func(ip netip.Addr) bool { return ip == loopback }
			defer func() { controladdr.UsableForTest = nil }()

			dir := filepath.Join(t.TempDir(), "ab12")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, controladdr.FileName)
			record := `{"url":"` + url + `","address":"127.0.0.1","key":"` + tt.remembered.String() + `"}`
			if err := os.WriteFile(path, []byte(record), 0o600); err != nil {
				t.Fatal(err)
			}
			address := controladdr.New(url, t.Logf)
			address.Load(path)
			if tt.failed {
				try := address.Try()
				if ips := address.Candidates(try.Context(t.Context()), host); len(ips) != 1 {
					t.Fatalf("the last address: %v", ips)
				}
				try.Failed(t.Context())
			}

			hi := hostinfo.New()
			hi.BackendLogID = "test"
			dialer := tsdial.NewDialer(netmon.NewStatic())
			bus := eventbustest.NewBus(t)
			dialer.SetBus(bus)
			machineKey := key.NewMachine()
			c, err := NewDirect(Options{
				ServerURL: url, Hostinfo: hi, Dialer: dialer, Bus: bus, Logf: t.Logf, ControlAddress: address,
				GetMachinePrivateKey: func() (key.MachinePrivate, error) { return machineKey, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			errDNS := errors.New("no DNS")
			c.dnsCache.LookupIPForTest = func(context.Context, string) ([]netip.Addr, error) { return nil, errDNS }
			c.dnsCache.LookupIPFallback = func(context.Context, string) ([]netip.Addr, error) { return nil, errDNS }
			if tt.known {
				c.mu.Lock()
				c.serverNoiseKey, c.serverLegacyKey = serverPriv.Public(), serverPriv.Public()
				c.mu.Unlock()
			}

			login := func() error {
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				_, err := c.TryLogin(ctx, LoginDefault)
				return err
			}
			ping := func(when string) {
				t.Helper()
				before, pr := asked.Load(), &tailcfg.PingRequest{URL: url + "/ping"}
				c.answerPing(pr) // HEAD
				err := postPingResult(time.Now(), t.Logf, c.httpc, pr, &tailcfg.PingResponse{})
				if got := gotPings.Load(); err == nil || got != 0 || asked.Load() != before {
					t.Errorf("pings %s: %v; the server got %d, and the service was asked %d times", when, err, got, asked.Load()-before)
				}
			}

			ping("at first")
			err = login()
			ping("after the first login")
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("the login: %v, want %q", err, tt.wantErr)
			}
			if got := asked.Load(); got != tt.wantAsked {
				t.Errorf("after the first login: asked %d times, want %d", got, tt.wantAsked)
			}
			if tt.wantAsked2 > tt.wantAsked {
				login()
				ping("after the second login")
				if got := asked.Load(); got != tt.wantAsked2 {
					t.Errorf("after the second login: asked %d times, want %d", got, tt.wantAsked2)
				}
			}
			if got := gotData.Load(); got != tt.wantData {
				t.Errorf("the server got data inside Noise: %v, want %v", got, tt.wantData)
			}
		})
	}
}
