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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/hostinfo"
	"tailscale.com/net/controladdr"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus/eventbustest"
)

// The last address of the control server is only another way to the same
// server. Its name stays in the request, and a server with another key gets
// nothing but the question for its key. No name is looked up outside this
// test, and it only connects to itself. (TailSocks desktop)
func TestControlAddress(t *testing.T) {
	serverKey, otherKey := key.NewMachine().Public(), key.NewMachine().Public()
	for _, tt := range []struct {
		name    string
		block   bool
		sends   key.MachinePublic
		lookup  bool // the ordinary lookup works
		wantErr string
		// The requests that the server sees, without their number.
		want []string
	}{
		{"the block is off", false, serverKey, false, "no DNS", nil},
		{"the same server", true, serverKey, false, "register request", []string{"/key", "/ts2021"}},
		{"another server at its address", true, otherKey, false, "another key", []string{"/key"}},
		{"a new key, but the name is found", true, otherKey, true, "register request", []string{"/key", "/ts2021"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var paths, hosts []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths, hosts = append(paths, r.URL.Path), append(hosts, r.Host)
				mu.Unlock()
				if r.URL.Path == "/key" {
					json.NewEncoder(w).Encode(tailcfg.OverTLSPublicKeyResponse{PublicKey: tt.sends})
					return
				}
				http.Error(w, "test", http.StatusTeapot)
			}))
			defer srv.Close()
			_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
			host := net.JoinHostPort("control.invalid", port)
			url := "http://" + host

			controladdr.Enable(func() bool { return tt.block })
			defer controladdr.Enable(func() bool { return false })
			address := controladdr.New(url, t.Logf)
			path := filepath.Join(t.TempDir(), controladdr.FileName)
			record := `{"url":"` + url + `","address":"127.0.0.1","key":"` + serverKey.String() + `"}`
			if err := os.WriteFile(path, []byte(record), 0o600); err != nil {
				t.Fatal(err)
			}
			address.Load(path)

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
			c.dnsCache.LookupIPForTest = func(context.Context, string) ([]netip.Addr, error) {
				if tt.lookup {
					return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
				}
				return nil, errDNS
			}
			c.dnsCache.LookupIPFallback = func(context.Context, string) ([]netip.Addr, error) { return nil, errDNS }

			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			if _, err := c.TryLogin(ctx, LoginDefault); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("the login: %v, want %q", err, tt.wantErr)
			}
			mu.Lock()
			defer mu.Unlock()
			slices.Sort(paths)
			if got := slices.Compact(paths); !slices.Equal(got, tt.want) {
				t.Errorf("the server saw %q, want %q", got, tt.want)
			}
			for _, h := range hosts {
				if h != host {
					t.Errorf("a request for %q, want %q", h, host)
				}
			}
		})
	}
}
