// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import "os"

// TailSocks desktop: the check of other_clients.go on macOS.
//
// The clients share less here than on Linux: ours has its own names for DNS
// and removes only its own routes. But two clients with a tunnel both want
// the routes to 100.64.0.0/10, the second one does not get them and macOS
// reports no error, and the open source tailscaled writes files with the
// same names into /etc/resolver. The official apps are network extensions,
// not a tailscaled; they are found by the names of their processes.
//
// other_clients_macos.go, its test and other_clients_macos_darwin.go are
// go/internal/tunmac/clients*.go of the desktop repository, word for word but
// for the package. A test there compares them.

func init() {
	otherClients = func(string) ([]string, error) {
		all, err := macProcesses()
		if err != nil {
			return nil, err
		}
		return macClients(all, os.Getpid()), nil
	}
}
