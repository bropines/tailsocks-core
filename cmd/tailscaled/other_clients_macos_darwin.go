// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"

	"golang.org/x/sys/unix"
)

// macProcesses lists the running processes. It only reads.
func macProcesses() ([]macProcess, error) {
	const zombie = 5 // SZOMB in sys/proc.h
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	var out []macProcess
	first := false
	for i := range all {
		k := &all[i]
		pid := int(k.Proc.P_pid)
		first = first || pid == 1
		if k.Proc.P_stat == zombie {
			continue
		}
		p := macProcess{
			PID:  pid,
			Root: k.Eproc.Ucred.Uid == 0 || k.Eproc.Pcred.P_ruid == 0 || k.Eproc.Pcred.P_svuid == 0,
			Name: unix.ByteSliceToString(k.Proc.P_comm[:]),
		}
		if p.Root && macCandidate(p.Name) {
			// If this fails, it has just ended or may not be read. Then it
			// has no arguments, which counts as a client.
			if b, err := unix.SysctlRaw("kern.procargs2", pid); err == nil {
				if path, args, err := parseProcArgs(b); err == nil {
					p.Path, p.Args = path, args
				}
			}
		}
		out = append(out, p)
	}
	if !first {
		return nil, errors.New("the system does not list the processes of other users")
	}
	return out, nil
}
