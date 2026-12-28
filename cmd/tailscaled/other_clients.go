// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

// TailSocks desktop: no TUN beside another Tailscale client.
//
// All Tailscale clients on a Linux computer share the firewall chains ts-*,
// routing table 52 and its rules, whatever their TUN is called. The start of
// a tailscaled with TUN and its --cleanup both delete them, so the other
// client loses its connections and does not get them back (the VM test kit in
// the desktop repository). So tailscaled itself looks for another client
// right before it would clean up or change a rule, and ends instead with the
// reason. The TUN service looks too, with the same code, but a client can
// start between its look and our start.
//
// Userspace networking changes none of this and is never refused.
//
// other_clients_procfs.go is go/internal/tunservice/procfs.go of the desktop
// repository, word for word but for the package. A test there compares them.

import (
	"fmt"
	"strings"
)

// otherClients returns the other clients that change this computer's network,
// for a tailscaled whose TUN has this name. An error means that it is not
// known. It is nil where clients do not share rules, or where this is not
// written yet.
var otherClients func(tun string) ([]string, error)

// refuseOtherClients returns an error if a TUN with this name must not be
// started or cleaned up now.
func refuseOtherClients(tun string) error {
	if otherClients == nil || tun == "userspace-networking" {
		return nil
	}
	found, err := otherClients(tun)
	if err != nil {
		return fmt.Errorf("tailsocks-other-client: it is not known whether another Tailscale client runs, so nothing was changed: %w", err)
	}
	if len(found) > 0 {
		return fmt.Errorf("tailsocks-other-client: another Tailscale client runs (%s). Two of them break each other's network, so nothing was changed. Stop it first", strings.Join(found, ", "))
	}
	return nil
}
