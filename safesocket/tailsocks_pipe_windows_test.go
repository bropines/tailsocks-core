// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package safesocket

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// What windowsSDDL gives to whom, as Windows understands it. A test with two
// users is in the kit of TailSocks desktop: it needs a real other user.
func TestWindowsSDDL(t *testing.T) {
	const (
		createInstance = 0x4
		genericWrite   = uint32(windows.GENERIC_WRITE)
		change         = windows.GENERIC_ALL | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE
		need           = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.READ_CONTROL
	)
	sd, err := windows.SecurityDescriptorFromString(windowsSDDL)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	users, seen := "S-1-5-32-545", map[string]bool{}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("the entry %d has the type %d", i, ace.Header.AceType)
		}
		sid, mask := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String(), uint32(ace.Mask)
		seen[sid] = true
		switch sid {
		case users:
			if mask&(createInstance|genericWrite|uint32(change)) != 0 {
				t.Errorf("users may create instances of the pipe or change it: %#x", mask)
			}
			if mask&uint32(need) != uint32(need) {
				t.Errorf("users cannot read and write the pipe: %#x", mask)
			}
		case "S-1-5-18", "S-1-5-32-544": // the system, administrators
			if mask&genericWrite == 0 && mask&createInstance == 0 {
				t.Errorf("%s cannot serve the pipe: %#x", sid, mask)
			}
		default:
			t.Errorf("%s has access: %#x", sid, mask)
		}
	}
	if !seen[users] || len(seen) != 3 {
		t.Errorf("the entries are for %v", seen)
	}
	if strings.Contains(windowsSDDL, "O:") {
		t.Error("it sets an owner, which an ordinary user cannot")
	}
	if uint32(clientAccess)&(genericWrite|createInstance) != 0 {
		t.Errorf("clients ask for the right to create instances: %#x", uint32(clientAccess))
	}
}

// isAdministrator reports whether windowsSDDL lets this process serve
// clients. Only a group that is turned on counts: an administrator's program
// that was not started "as administrator" is an ordinary one. The system is
// in the group too.
func isAdministrator(t *testing.T) bool {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	// Not IsElevated: other powerful groups are elevated too.
	admin, err := windows.Token(0).IsMember(sid)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("administrator's rights: %v", admin)
	return admin
}

// testAcceptRefused is for a user without an administrator's rights, whose
// Listen has worked. No client takes part, so only Accept can be refused. Of
// all that it does, only the call that makes an instance fails like this.
func testAcceptRefused(t *testing.T, ln net.Listener, sock string) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		want := os.PathError{Op: "open", Path: sock, Err: windows.ERROR_ACCESS_DENIED}
		if got, ok := err.(*os.PathError); !ok || *got != want {
			t.Errorf("Accept: got %T %v; want %v", err, err, &want)
		} else {
			t.Logf("Listen works, and Accept is refused: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("Accept is not refused, it waits for a client")
	}
	if err := ln.Close(); err != nil { // it does not wait forever
		t.Errorf("Close: %v", err)
	}
}

func testPipe(name string) string {
	return fmt.Sprintf(`\\.\pipe\tailsocks-test-%d-%s`, os.Getpid(), name)
}

func testListener(t *testing.T, ln net.Listener, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
}

// FILE_CREATE_PIPE_INSTANCE alone decides who may make an instance. Accept
// also asks for other rights of GENERIC_WRITE that users do not have. An
// attacker would not, so this asks only for what users have. The pipes are
// for the current user alone, so it is the same for an administrator.
func TestWindowsSDDLInstance(t *testing.T) {
	mask, _, _ := strings.Cut(strings.TrimPrefix(windowsSDDL, "D:P(A;;"), ";;;BU)")
	parsed, err := strconv.ParseUint(mask, 0, 32)
	if err != nil {
		t.Fatalf("what users may do: %v", err)
	}
	users := uint32(parsed)
	me, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		mask uint32
		want error
	}{
		{"control", users | 0x4, nil},
		{"users", users, windows.STATUS_ACCESS_DENIED},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := testPipe("instance-" + tt.name)
			ln, err := listenSDDL(path, fmt.Sprintf("D:P(A;;%#x;;;%s)", tt.mask, me))
			testListener(t, ln, err)
			if err := makeInstance(path, users); err != tt.want {
				t.Errorf("an instance of a pipe with %#x: got %v; want %v", tt.mask, err, tt.want)
			} else {
				t.Logf("an instance of a pipe with %#x: %v", tt.mask, err)
			}
		})
	}
}

// makeInstance asks for another instance of the pipe, as go-winio's Accept
// does but with this access, and closes it.
func makeInstance(path string, access uint32) error {
	name, err := windows.NewNTUnicodeString(strings.Replace(path, `\\.\`, `\??\`, 1))
	if err != nil {
		return err
	}
	oa := windows.OBJECT_ATTRIBUTES{ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	timeout := int64(-50 * 10000) // 50 ms
	if err := windows.NtCreateNamedPipeFile(&h, access, &oa, &iosb,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, 0,
		windows.FILE_PIPE_REJECT_REMOTE_CLIENTS, 0, 0, 0xffffffff, 256*1024, 256*1024, &timeout); err != nil {
		return err
	}
	return windows.CloseHandle(h)
}

// What a tailscaled run by a user for themselves needs, with or without an
// administrator's rights. All connections stay open, so each one needs an
// instance of its own.
func TestExpectedWindowsTypesCurrentUser(t *testing.T) {
	path := testPipe("user")
	ln, err := ListenCurrentUser(path)
	testListener(t, ln, err)
	isAdministrator(t) // only for the log
	for i := range 3 {
		client, server := connectPair(t, ln, path)
		if _, ok := server.(*WindowsClientConn); !ok {
			t.Errorf("accepted type %T; want *WindowsClientConn", server)
		}
		exchange(t, client, server, fmt.Sprintf("question %d", i))
		exchange(t, server, client, fmt.Sprintf("answer %d", i))
		t.Logf("connection %d: both directions work", i)
	}
}

// CONTROL: the client refuses a pipe that others can use too.
func TestExpectedWindowsTypesCurrentUserCheck(t *testing.T) {
	me, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	path := testPipe("shared")
	ln, err := listenSDDL(path, fmt.Sprintf("O:%sD:P(A;;GWGR;;;%s)(A;;0x12008b;;;BU)", me, me))
	testListener(t, ln, err)
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			io.Copy(io.Discard, c) // until the client leaves
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := ConnectCurrentUserContext(ctx, path)
	if err == nil {
		c.Close()
		t.Fatal("the client accepts a pipe that all users can use")
	}
	if want := "named pipe grants access to S-1-5-32-545"; !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v; want %q", err, want)
	}
	t.Logf("refused: %v", err)
}

// connectPair returns both ends of a new connection, which stay open until
// the test ends.
func connectPair(t *testing.T, ln net.Listener, path string) (client, server net.Conn) {
	t.Helper()
	type result struct {
		c   net.Conn
		err error
	}
	accepted := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		accepted <- result{c, err}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, dialErr := ConnectCurrentUserContext(ctx, path)
	if dialErr == nil {
		t.Cleanup(func() { client.Close() })
	}
	select {
	case r := <-accepted:
		if r.err == nil {
			t.Cleanup(func() { r.c.Close() })
		}
		if err := errors.Join(r.err, dialErr); err != nil {
			t.Fatalf("Accept: %v; connecting: %v", r.err, dialErr)
		}
		return client, r.c
	case <-time.After(10 * time.Second):
		t.Fatalf("Accept still waits; connecting: %v", dialErr)
	}
	return nil, nil
}

func exchange(t *testing.T, from, to net.Conn, text string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	if err := errors.Join(from.SetDeadline(deadline), to.SetDeadline(deadline)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(from, text); err != nil {
		t.Fatalf("writing %q: %v", text, err)
	}
	b := make([]byte, len(text))
	if _, err := io.ReadFull(to, b); err != nil || string(b) != text {
		t.Fatalf("got %q, %v; want %q", b, err, text)
	}
}
