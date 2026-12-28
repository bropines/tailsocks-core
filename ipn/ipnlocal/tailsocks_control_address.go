// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

// TailSocks desktop: the last address of the account's own control server; see
// net/controladdr. It is in the folder of the profile, which DeleteProfile
// removes. Upstream's Logout leaves that folder, so it has to delete the
// address itself.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"tailscale.com/ipn"
	"tailscale.com/net/controladdr"
	"tailscale.com/net/netmon"
)

// newControlAddressLocked is for the control client that startLocked makes.
// After a logout, also one that has failed, it starts without an address.
// b.mu must be held.
func (b *LocalBackend) newControlAddressLocked(serverURL string, loggedOut bool) *controladdr.Store {
	id := b.pm.CurrentProfile().ID()
	if loggedOut {
		b.deleteControlAddressLocked(id)
	}
	b.controlAddress = controladdr.New(serverURL, b.logf)
	if id != "" && !loggedOut {
		if dir := b.profileDataPathLocked(id); dir != "" {
			b.controlAddress.Load(filepath.Join(dir, controladdr.FileName))
		}
	}
	return b.controlAddress
}

// saveControlAddressLocked is called with a network map from the control
// server, so the connection has really worked, and after the profile got its
// ID. b.mu must be held.
func (b *LocalBackend) saveControlAddressLocked() {
	id := b.pm.CurrentProfile().ID()
	if b.controlAddress == nil || id == "" || b.pm.CurrentPrefs().LoggedOut() {
		return
	}
	dir, err := b.profileMkdirAllLocked(id)
	if err == nil {
		err = b.controlAddress.Save(filepath.Join(dir, controladdr.FileName))
	}
	if err != nil {
		b.logf("the last address of the control server was not saved: %v", err)
	}
}

// deleteControlAddressLocked deletes the file, also if this tailscaled would
// not use it. b.mu must be held.
func (b *LocalBackend) deleteControlAddressLocked(id ipn.ProfileID) {
	if id == "" {
		return
	}
	dir := b.profileDataPathLocked(id)
	if dir == "" {
		return
	}
	if err := os.Remove(filepath.Join(dir, controladdr.FileName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		b.logf("the last address of the control server was not deleted: %v", err)
	}
}

// controlAddressLinkChangeLocked: in another network the last address must
// fail again before its DNS may be asked. RebindLikelyRequired would not do:
// it is false while the new interface cannot be used yet. b.mu must be held.
func (b *LocalBackend) controlAddressLinkChangeLocked(delta *netmon.ChangeDelta) {
	if delta.DefaultInterfaceChanged || delta.InterfaceIPsChanged || delta.AvailableProtocolsChanged || delta.TimeJumped() {
		b.controlAddress.NetworkChanged()
	}
}

// forgetControlAddress is for the end of a logout, whether the control server
// has confirmed it or not.
func (b *LocalBackend) forgetControlAddress(id ipn.ProfileID, s *controladdr.Store) {
	s.Forget()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.deleteControlAddressLocked(id)
}
