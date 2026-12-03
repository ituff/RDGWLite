package main

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPasswordLockoutLifecycle(t *testing.T) {
	database, settings := newTestStore(t)
	ctx := t.Context()
	addTestUser(t, database, testUser, unitPassword)
	start := time.Now().Truncate(time.Second)
	wrong := func([]byte) ntVerification { return ntBadPassword }
	check := func(db *store, at time.Time, verify func([]byte) ntVerification, wantAllowed bool) time.Time {
		t.Helper()
		allowed, until, err := db.checkPassword(ctx, testUser, at, verify)
		if err != nil || allowed != wantAllowed {
			t.Fatalf("allowed=%v, want %v: %v", allowed, wantAllowed, err)
		}
		return until
	}
	recordFailuresBelowThreshold := func(at time.Time) {
		t.Helper()
		for range passwordFailureLimit - 1 {
			if until := check(database, at, wrong, false); !until.IsZero() {
				t.Fatal("account locked before the threshold")
			}
		}
	}
	recordFailuresBelowThreshold(start)
	nextWindow := start.Add(passwordFailureWindow)
	recordFailuresBelowThreshold(nextWindow)
	check(database, nextWindow, verifyTestPassword, true)
	recordFailuresBelowThreshold(nextWindow)
	check(database, nextWindow, verifyTestPassword, true)

	var transitions atomic.Int32
	var attempts sync.WaitGroup
	for range 2 * passwordFailureLimit {
		attempts.Go(func() {
			allowed, until, err := database.checkPassword(ctx, testUser, nextWindow, wrong)
			if err != nil || allowed {
				t.Errorf("concurrent password failure: allowed=%v err=%v", allowed, err)
			}
			if !until.IsZero() {
				transitions.Add(1)
			}
		})
	}
	attempts.Wait()
	if got := transitions.Load(); got != 1 {
		t.Fatalf("got %d lock events, want exactly one", got)
	}

	reopened, err := openStore(ctx, settings.state, settings.key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.db.Close()
	deadline := nextWindow.Add(passwordLockDuration)
	check(reopened, deadline.Add(-time.Second), wrong, false)
	check(reopened, deadline.Add(-time.Second), verifyTestPassword, false)
	check(reopened, deadline, verifyTestPassword, true)

	recordFailuresBelowThreshold(deadline)
	if until := check(database, deadline, wrong, false); !until.Equal(deadline.Add(passwordLockDuration)) {
		t.Fatalf("unexpected lock deadline: %s", until)
	}
	newSecret, err := database.seal(testUser, ntPasswordHash(unitPassword))
	if err != nil {
		t.Fatal(err)
	}
	if err := database.change(ctx, "UPDATE users SET secret=? WHERE username=?", newSecret, testUser); err != nil {
		t.Fatal(err)
	}
	check(reopened, deadline, verifyTestPassword, true)

	if err := usersCommand(ctx, database, []string{"disable", testUser}); err != nil {
		t.Fatal(err)
	}
	if err := usersCommand(ctx, database, []string{"unlock", testUser}); err != nil {
		t.Fatal(err)
	}
	check(reopened, deadline, verifyTestPassword, false)
}
