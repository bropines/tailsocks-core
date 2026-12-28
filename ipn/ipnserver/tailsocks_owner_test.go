// Copyright (c) TailSocks contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnserver_test

import (
	"context"
	"strings"
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/ipn/lapitest"
)

const tailsocksOwnerEnv = "TS_LOCALAPI_OWNER"

func TestTailSocksOwner(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_FAKE_GOOS", "windows")
	ctx := context.Background()
	server := lapitest.NewServer(t, lapitest.WithLogging(false))
	owner, other := server.ClientWithName("Owner"), server.ClientWithName("Other")
	if owner.Actor.UserID() == "" || owner.Actor.UserID() == other.Actor.UserID() {
		t.Fatalf("the test's users are %q and %q", owner.Actor.UserID(), other.Actor.UserID())
	}
	refused := func(c *lapitest.Client, who string) {
		t.Helper()
		_, err := c.Status(ctx)
		if err == nil || !strings.Contains(err.Error(), "401 Unauthorized: TUN on this computer belongs to the user "+string(owner.Actor.UserID())) {
			t.Fatalf("%s: err = %v, want a refusal that names the owner", who, err)
		}
	}
	allowed := func(c *lapitest.Client, who string) {
		t.Helper()
		if _, err := c.Status(ctx); err != nil {
			t.Fatalf("%s: %v", who, err)
		}
	}

	// CONTROL: without an owner, a user gets in while nobody is connected.
	allowed(other, "another user, no owner set")

	envknob.SetenvForTest(t, tailsocksOwnerEnv, string(owner.Actor.UserID()))
	// Nobody is connected, and upstream would make this user the node's.
	refused(other, "another user")
	server.CheckCurrentUser(nil)
	// An administrator is a user like any other here.
	admin := server.ClientFor(&ipnauth.TestActor{Name: "Admin", UID: "S-1-5-21-1-0-0-500", LocalAdmin: true})
	refused(admin, "an administrator")
	// Someone whose user Windows did not tell.
	refused(server.ClientFor(&ipnauth.TestActor{Name: "Nobody"}), "a caller without a user ID")

	allowed(owner, "the owner")
	_, cancel := owner.WatchIPNBus(ctx, 0)
	server.CheckCurrentUser(owner.Actor)
	// While the owner is connected: still nobody else, but the system.
	refused(other, "another user while the owner is connected")
	allowed(server.ClientFor(&ipnauth.TestActor{Name: "SYSTEM", UID: "S-1-5-18", LocalSystem: true}), "the system")
	cancel()
	server.BlockWhileInUse(ctx)
	refused(other, "another user after the owner left")
	server.CheckCurrentUser(nil)

	// The owner is another user now, as after "take" and a new start.
	envknob.SetenvForTest(t, tailsocksOwnerEnv, string(other.Actor.UserID()))
	allowed(other, "the new owner")
	if _, err := owner.Status(ctx); err == nil {
		t.Fatal("the old owner still gets in")
	}
}
