package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Unlock gate: at most one OmaSeal passphrase prompt per user at a time,
// across the provider daemon and CLI processes. A per-user flock in the
// agent runtime dir serializes the "re-check unlocked, then prompt" step, so
// a request that waited behind another's prompt finds the store unlocked and
// does not prompt again. The lock file holds no data.
//
// Failure sharing is in-process only (the daemon's single-flight); a waiter
// in another process that finds the store still locked prompts fresh.

const unlockGateFile = "unlock-prompt.lock"

// unlockGatePoll is how often a waiter retries the non-blocking flock; a
// package var so tests can shorten it.
var unlockGatePoll = 50 * time.Millisecond

// unlockGateContended runs once per acquire, the first time the flock is
// held by someone else. A no-op in real builds; tests use it to know a waiter
// has actually reached contention before releasing the holder.
var unlockGateContended = func() {}

// unlockGateMaxWait bounds how long a waiter queues behind another prompt
// before giving up with unlock_pending, so a prompt left open in a forgotten
// terminal cannot stall every other unlock. A package var so tests shorten it.
var unlockGateMaxWait = 60 * time.Second

// unlockPendingHelp is the help line for a waiter that gave up.
const unlockPendingHelp = "answer or cancel the other OmaSeal unlock prompt, then retry"

// cliGateNotice tells a terminal user why the command is not prompting yet.
func cliGateNotice() {
	fmt.Fprintf(os.Stderr, "waiting for another OmaSeal unlock prompt (another terminal or dialog); giving up after %s.\n", unlockGateMaxWait)
}

func errUnlockPending() error {
	return newError("unlock_pending", unlockPendingHelp,
		errors.New("another OmaSeal unlock prompt is still open"))
}

// withUnlockGate runs unlock under the per-user gate. If unlocked reports
// true once the gate is held (someone else unlocked meanwhile, or already
// was), unlock is skipped and nil returned. notice (may be nil) runs once if
// the gate is held by someone else, so the caller can say it is waiting. A
// ctx that ends while waiting returns ctx.Err(); a wait longer than
// unlockGateMaxWait returns unlock_pending unless unlocked now reports true.
// Neither touches the holder's prompt.
func withUnlockGate(ctx context.Context, notice func(), unlocked func() bool, unlock func() error) error {
	release, err := acquireUnlockGate(ctx, notice)
	if err != nil {
		// A path that skips the gate (the panel's --passphrase-stdin) may
		// have unlocked the store while this caller waited.
		if codeFromError(err) == "unlock_pending" && unlocked() {
			return nil
		}
		return err
	}
	defer release()
	if unlocked() {
		return nil
	}
	return unlock()
}

// acquireUnlockGate takes the exclusive flock, polling with LOCK_NB so the
// wait honors ctx and unlockGateMaxWait. O_NOFOLLOW refuses a symlink
// planted at the lock path (the runtime dir may be the /tmp fallback).
func acquireUnlockGate(ctx context.Context, notice func()) (func(), error) {
	path := filepath.Join(agentRuntimeDir(), unlockGateFile)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	contended := false
	giveUp := time.NewTimer(unlockGateMaxWait)
	defer giveUp.Stop()
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				f.Close()
			}, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			f.Close()
			return nil, err
		}
		if !contended {
			contended = true
			if notice != nil {
				notice()
			}
			unlockGateContended()
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-giveUp.C:
			f.Close()
			return nil, errUnlockPending()
		case <-time.After(unlockGatePoll):
		}
	}
}
