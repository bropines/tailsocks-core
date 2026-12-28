// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package main

import (
	"net"
	"os"
)

// officialTUN is the default name, which a client with another program name
// has too.
const officialTUN = "tailscale0"

func init() {
	otherClients = func(tun string) ([]string, error) {
		found, err := daemons("/proc", os.Getpid())
		if err != nil {
			return nil, err
		}
		if tun == officialTUN {
			return found, nil // then that interface may be our own
		}
		all, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		for _, i := range all {
			if i.Name == officialTUN {
				found = append(found, "the network interface "+officialTUN)
			}
		}
		return found, nil
	}
}
