// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"strings"
	"testing"
)

// ok is what other_clients_procfs_test.go has from its own package.
func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRefuseOtherClients(t *testing.T) {
	old := otherClients
	defer func() { otherClients = old }()
	asked := ""
	set := func(found []string, err error) {
		otherClients = func(tun string) ([]string, error) {
			asked = tun
			return found, err
		}
	}

	set([]string{"tailscaled (PID 7)"}, nil)
	if err := refuseOtherClients("userspace-networking"); err != nil || asked != "" {
		t.Errorf("userspace networking was refused or looked: %v, %q", err, asked)
	}
	if err := refuseOtherClients("tailsocks0"); err == nil || !strings.Contains(err.Error(), "PID 7") || asked != "tailsocks0" {
		t.Errorf("another client: %v, asked for %q", err, asked)
	}
	set(nil, errors.New("no list"))
	if err := refuseOtherClients("tailsocks0"); err == nil || !strings.Contains(err.Error(), "not known") {
		t.Errorf("what is not known was taken for none: %v", err)
	}
	set(nil, nil)
	ok(t, refuseOtherClients("tailsocks0"))
	otherClients = nil // a system without the check
	ok(t, refuseOtherClients("tailsocks0"))
}
