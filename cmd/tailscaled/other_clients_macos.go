// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || darwin

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// These are only used on macOS. They are built for Linux too, so that their
// tests also run there.

// macProcess is a running process as macOS lists it.
type macProcess struct {
	PID  int
	Root bool   // its real, effective or saved user is root
	Name string // the kernel's short name, at most 16 bytes
	// Path and Args are as the process was started, and empty if they could
	// not be read. A process can change them in its own memory, so they say
	// something only about a process of root.
	Path string
	Args []string
}

// macCandidate reports whether the name is one that macClients looks at, so
// that only those need their Path and Args read.
func macCandidate(name string) bool {
	return strings.Contains(name, "tailscaled") || macExtension(name)
}

// macExtension reports whether the name is that of the official app's network
// extension. The one from the App Store is called IPNExtension. The one of
// the app from tailscale.com is a system extension called
// io.tailscale.ipn.macsys.network-extension, of which the kernel keeps the
// first 16 bytes.
func macExtension(name string) bool {
	return name == "IPNExtension" || strings.HasPrefix(name, "io.tailscale.ipn")
}

// macClients finds every Tailscale client that changes this computer's
// network, except own. On macOS the clients share less than on Linux: ours
// has its own names for DNS (patch 80) and removes only its own routes (patch
// 86). What is left: two clients both want the routes to 100.64.0.0/10, and
// the one that comes second does not get them and says nothing; and the open
// source tailscaled writes files with the same names into /etc/resolver.
//
// These do not count:
//   - a process that is not root's, whatever it is called: otherwise any user
//     could keep TUN from starting. If the App Store's extension does not run
//     as root, it is not found.
//   - userspace networking, such as our proxy accounts,
//   - tailscaled's helpers, such as for an SSH session.
//
// A tailscaled whose arguments cannot be read counts.
func macClients(all []macProcess, own int) (found []string) {
	for _, p := range all {
		switch {
		case p.PID == own || !p.Root:
		case macExtension(p.Name):
			found = append(found, fmt.Sprintf("the official Tailscale app's network extension (PID %d)", p.PID))
		case strings.Contains(p.Name, "tailscaled") && (len(p.Args) == 0 || usesTUN(p.Args)):
			found = append(found, fmt.Sprintf("%s (PID %d)", p.Name, p.PID))
		}
	}
	return found
}

// parseProcArgs reads what the sysctl kern.procargs2 returns: the number of
// arguments, the path of the program, zero bytes, the arguments and then the
// environment, which is not read.
func parseProcArgs(b []byte) (path string, args []string, err error) {
	if len(b) < 4 {
		return "", nil, errors.New("the arguments are cut off")
	}
	count := int(int32(binary.LittleEndian.Uint32(b)))
	rest := b[4:]
	end := bytes.IndexByte(rest, 0)
	if end <= 0 || count < 0 || count > len(rest) {
		return "", nil, errors.New("the arguments make no sense")
	}
	path = string(rest[:end])
	rest = bytes.TrimLeft(rest[end:], "\x00")
	for range count {
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			return "", nil, errors.New("the arguments are cut off")
		}
		args = append(args, string(rest[:end]))
		rest = rest[end+1:]
	}
	return path, args, nil
}
