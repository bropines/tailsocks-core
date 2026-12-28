// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"tailscale.com/net/dns"
	"tailscale.com/types/logger"
)

const cleanUpChild = "TAILSOCKS_TEST_CLEANUP"

// TestCleanUpExitCode runs the real main with --cleanup in a child process, in
// which only the Windows part is replaced. run returns before it touches
// anything else.
func TestCleanUpExitCode(t *testing.T) {
	if what := os.Getenv(cleanUpChild); what != "" {
		dns.HookCleanUpRules.SetForTest(func(logger.Logf) error {
			if what == "fail" {
				return errors.New("the rule is locked")
			}
			return nil
		})
		os.Args = []string{"tailscaled", "--cleanup", "--statedir=" + os.Getenv(cleanUpChild+"_DIR"), "--syspolicy-file="}
		if what == "ok" {
			defer os.Exit(0) // main must return
		}
		main()
		return
	}
	for what, wantCode := range map[string]int{"ok": 0, "fail": 1} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCleanUpExitCode$")
		// If run went on, TS_PLEASE_PANIC would stop it before the real cleanup.
		cmd.Env = append(os.Environ(), cleanUpChild+"="+what, "TS_PLEASE_PANIC=true",
			cleanUpChild+"_DIR="+t.TempDir(), // the child exits before it could remove its own
			"TS_NO_LOGS_NO_SUPPORT=true", "TS_LOGS_DIR="+t.TempDir())
		out, err := cmd.CombinedOutput()
		if code := cmd.ProcessState.ExitCode(); code != wantCode {
			t.Errorf("%s: exit code %d (%v), want %d:\n%s", what, code, err, wantCode, out)
		}
		if got := strings.Contains(string(out), "cleanup: the rule is locked"); got != (what == "fail") {
			t.Errorf("%s: the reason is shown: %v\n%s", what, got, out)
		}
	}
}

// Every tailscaled starts with run, also a proxy next to the TUN service.
func TestStartKeepsRules(t *testing.T) {
	called := 0
	t.Cleanup(dns.HookCleanUpRules.SetForTest(func(logger.Logf) error {
		called++
		return nil
	}))
	old := args.cleanUp
	t.Cleanup(func() { args.cleanUp = old })
	args.cleanUp = false
	if done, err := cleanUpRules(t.Logf); done || err != nil || called != 0 {
		t.Errorf("a normal start: done %v, %v, called %d times", done, err, called)
	}
	args.cleanUp = true
	if done, err := cleanUpRules(t.Logf); !done || err != nil || called != 1 {
		t.Errorf("--cleanup: done %v, %v, called %d times", done, err, called)
	}
}
