// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"tailscale.com/types/logger"
	"tailscale.com/util/winutil"
	"tailscale.com/util/winutil/gp"
)

// nrptNotifyValueName is set in our key from before a cleanup removes a group
// policy rule until Windows was told about it. Only LocalSystem may tell it.
// If that fails, the next cleanup finds no rule, but must still tell it.
const nrptNotifyValueName = `NRPTNotifyPolicy`

func init() {
	HookCleanUpRules.Set(func(logf logger.Logf) error {
		return cleanUpOwnRules(logf, &windowsRules{
			db:     &nrptRuleDatabase{logf: logf},
			notify: gp.NotifyMachinePolicyChange,
			flush:  func() error { return flushAfterCleanup(logf) },
		})
	})
}

type windowsRules struct {
	db            *nrptRuleDatabase // only to delete keys: it watches nothing
	notify, flush func() error
}

func (r *windowsRules) ids() ([]string, error) { return savedRuleIDs() }

func (r *windowsRules) remove(id string) error {
	key, err := registry.OpenKey(nrptRoot, nrptBaseGP+`\`+id, registry.QUERY_VALUE)
	if err == nil {
		key.Close()
		err = r.markNotify()
	}
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return r.db.delRuleKeys([]string{id})
}

func (r *windowsRules) markNotify() error {
	key, _, err := registry.CreateKey(nrptRoot, winutil.RegBase, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetDWordValue(nrptNotifyValueName, 1)
}

func (r *windowsRules) apply() error {
	return errors.Join(r.notifyIfMarked(), r.flush())
}

func (r *windowsRules) notifyIfMarked() error {
	key, err := registry.OpenKey(nrptRoot, winutil.RegBase, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("opening %q: %w", winutil.RegBase, err)
	}
	defer key.Close()
	_, _, err = key.GetIntegerValue(nrptNotifyValueName)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", nrptNotifyValueName, err)
	}
	if err := r.notify(); err != nil {
		return fmt.Errorf("telling Windows about the group policy change, which only LocalSystem may do: %w", err)
	}
	return delValue(key, nrptNotifyValueName)
}

func (r *windowsRules) forget() error { return forgetRuleIDs() }

// flushAfterCleanup waits for both commands, because this process ends soon.
func flushAfterCleanup(logf logger.Logf) error {
	ipconfig := func(arg string) error {
		cmd := exec.Command("ipconfig", arg)
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS}
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("ipconfig %s: %w", arg, err)
		}
		return nil
	}
	if err := ipconfig("/registerdns"); err != nil {
		logf("cleanup: %v", err) // not an error: it may need a network
	}
	return ipconfig("/flushdns")
}
