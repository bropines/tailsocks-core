// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

// TailSocks desktop: edits with a condition, see ipn/tailsocks_prefs_if.go.

import (
	"errors"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/syncs"
)

// EditPrefsIfAs is EditPrefsAs that makes the edit only if cond holds, in the
// same step. A nil cond always holds.
func (b *LocalBackend) EditPrefsIfAs(mp *ipn.MaskedPrefs, cond *ipn.PrefsIf, actor ipnauth.Actor) (ipn.PrefsView, error) {
	if mp.SetsInternal() {
		return ipn.PrefsView{}, errors.New("can't set Internal fields")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkPrefsIfLocked(cond); err != nil {
		return ipn.PrefsView{}, err
	}
	return b.editPrefsLocked(actor, mp)
}

// SetUseExitNodeEnabledIf is SetUseExitNodeEnabled only if cond holds, in the
// same step.
func (b *LocalBackend) SetUseExitNodeEnabledIf(actor ipnauth.Actor, v bool, cond *ipn.PrefsIf) (ipn.PrefsView, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkPrefsIfLocked(cond); err != nil {
		return ipn.PrefsView{}, err
	}
	return b.setUseExitNodeEnabledLocked(actor, v)
}

// CheckPrefsIf says whether cond holds now. It decides nothing: LocalAPI asks
// it only before what EditPrefsIfAs cannot undo, such as the routes of an app
// connector.
func (b *LocalBackend) CheckPrefsIf(cond *ipn.PrefsIf) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.checkPrefsIfLocked(cond)
}

func (b *LocalBackend) checkPrefsIfLocked(cond *ipn.PrefsIf) error {
	syncs.RequiresMutex(&b.mu)
	if cond == nil {
		return nil
	}
	profile := b.pm.CurrentProfile()
	return cond.Check(profile.ID(), profile.NodeID(), b.pm.CurrentPrefs())
}
