package main

import (
	"context"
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

// withUnlockGate runs unlock under the per-user gate. If unlocked reports
// true once the gate is held (someone else unlocked meanwhile, or already
// was), unlock is skipped and nil returned. A ctx that ends while waiting
// returns ctx.Err() without touching the holder's prompt.
func withUnlockGate(ctx context.Context, unlocked func() bool, unlock func() error) error {
	release, err := acquireUnlockGate(ctx)
	if err != nil {
		return err
	}
	defer release()
	if unlocked() {
		return nil
	}
	return unlock()
}

// acquireUnlockGate takes the exclusive flock, polling with LOCK_NB so the
// wait honors ctx. O_NOFOLLOW refuses a symlink planted at the lock path
// (the runtime dir may be the /tmp fallback).
func acquireUnlockGate(ctx context.Context) (func(), error) {
	path := filepath.Join(agentRuntimeDir(), unlockGateFile)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	contended := false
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
			unlockGateContended()
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(unlockGatePoll):
		}
	}
}
