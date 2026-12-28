// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// These are only used on Linux. They are built for macOS too, so that their
// tests also run there.

// daemons finds in proc, a Linux /proc, every tailscaled that can change this
// computer's network, except own. These cannot, and do not count:
//   - one without the rights, whatever it is called: otherwise any user could
//     keep TUN from starting,
//   - one in another network namespace, such as in a container,
//   - userspace networking, such as our proxy accounts,
//   - tailscaled's helpers, such as for an SSH session.
//
// A program with another name is not found.
func daemons(proc string, own int) (found []string, err error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	first := false
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		first = first || pid == 1
		if pid == own {
			continue
		}
		name, conflicts, err := daemon(proc, e.Name())
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue // it has just ended
		}
		if err != nil {
			return nil, fmt.Errorf("process %d: %w", pid, err)
		}
		if conflicts {
			found = append(found, fmt.Sprintf("%s (PID %d)", name, pid))
		}
	}
	if !first { // such as with hidepid
		return nil, errors.New("the system hides the processes of other users")
	}
	return found, nil
}

func daemon(proc, pid string) (name string, conflicts bool, err error) {
	dir := filepath.Join(proc, pid)
	b, err := os.ReadFile(filepath.Join(dir, "comm"))
	// NixOS starts ".tailscaled-wrapped", and the kernel cuts long names.
	if name = strings.TrimSpace(string(b)); err != nil || !strings.Contains(name, "tailscaled") {
		return "", false, err
	}
	b, err = os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return "", false, err
	}
	root, netAdmin, ended, err := rights(string(b))
	if err != nil || ended || !root && !netAdmin {
		return "", false, err
	}
	same := func(ns string) (bool, error) {
		other, err := os.Readlink(filepath.Join(dir, "ns", ns))
		if err != nil {
			return false, err
		}
		ours, err := os.Readlink(filepath.Join(proc, "self", "ns", ns))
		if err != nil { // even if it is missing, the other process is not
			return false, fmt.Errorf("our own namespace is not known: %v", err)
		}
		return other == ours, nil
	}
	if ok, err := same("net"); err != nil || !ok {
		return "", false, err
	}
	if !root { // every user can have this right in a user namespace of their own
		if ok, err := same("user"); err != nil || !ok {
			return "", false, err
		}
	}
	b, err = os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return "", false, err
	}
	return name, usesTUN(strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")), nil
}

// rights reads /proc/PID/status. The UIDs in it are as we see them, also for a
// process in a user namespace.
func rights(status string) (root, netAdmin, ended bool, err error) {
	const capNetAdmin = 12
	var uid, caps, state bool
	for _, line := range strings.Split(status, "\n") {
		key, value, _ := strings.Cut(line, ":")
		f := strings.Fields(value)
		switch {
		case key == "State" && len(f) > 0:
			state, ended = true, f[0] == "Z" || f[0] == "X"
		case key == "Uid" && len(f) == 4: // real, effective, saved, file system
			uid, root = true, slices.Contains(f[:3], "0")
		case key == "CapEff" && len(f) == 1:
			n, err := strconv.ParseUint(f[0], 16, 64)
			caps, netAdmin = err == nil, n&(1<<capNetAdmin) != 0
		}
	}
	if !uid || !caps || !state {
		return false, false, false, errors.New("its status cannot be read")
	}
	return root, netAdmin, ended, nil
}

// usesTUN is true if it is not certain.
func usesTUN(args []string) bool {
	if len(args) > 1 && slices.Contains([]string{
		"be-child", "serve-taildrive", "debug", "install-system-daemon", "uninstall-system-daemon",
	}, args[1]) {
		return false
	}
	tun := ""
	for n, a := range args {
		a, ok := strings.CutPrefix(a, "-")
		a = strings.TrimPrefix(a, "-")
		if v, has := strings.CutPrefix(a, "tun="); ok && has {
			tun = v
		} else if ok && a == "tun" && n+1 < len(args) {
			tun = args[n+1]
		}
	}
	return tun != "userspace-networking"
}
