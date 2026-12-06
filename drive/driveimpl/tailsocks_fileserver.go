// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package driveimpl

import (
	"net"
	"net/http"

	"github.com/tailscale/xnet/webdav"
)

// NewFileServerOn is for TailSocks on the desktop. It is NewFileServer with a
// listener of the caller's. If that is a Unix socket or a named pipe, the
// system lets only its user connect, and no port of the computer is open.
func NewFileServerOn(ln net.Listener) (*FileServer, error) {
	secretToken, err := generateSecretToken()
	if err != nil {
		return nil, err
	}
	return &FileServer{ln: ln, secretToken: secretToken, shareHandlers: make(map[string]http.Handler)}, nil
}

// AddShareFSLocked is AddShareLocked for the files that fs has, so the caller
// can leave some of a folder out.
func (s *FileServer) AddShareFSLocked(share string, fs webdav.FileSystem) {
	s.shareHandlers[share] = &webdav.Handler{
		FileSystem: &birthTimingFS{&normalizingFS{fs}},
		LockSystem: webdav.NewMemLS(),
	}
}
