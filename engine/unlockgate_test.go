package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func unlockGateTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	old := unlockGatePoll
	unlockGatePoll = 5 * time.Millisecond
	t.Cleanup(func() { unlockGatePoll = old })
	return dir
}

// waitForGateContention arms the contention hook; the returned channel
// receives once a waiter has found the gate held.
func waitForGateContention(t *testing.T) <-chan struct{} {
	t.Helper()
	ch := make(chan struct{}, 8)
	old := unlockGateContended
	unlockGateContended = func() { ch <- struct{}{} }
	t.Cleanup(func() { unlockGateContended = old })
	return ch
}

func awaitContention(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("waiter never reached the held gate")
	}
}

// Two concurrent requests: the holder prompts and unlocks; the waiter sees
// the unlock after acquiring the gate and never prompts.
func TestUnlockGateWaiterSharesSuccess(t *testing.T) {
	unlockGateTestDir(t)
	contention := waitForGateContention(t)
	var isUnlocked atomic.Bool
	var prompts atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})

	unlock := func() error {
		if prompts.Add(1) == 1 {
			close(entered)
			<-release
		}
		isUnlocked.Store(true)
		return nil
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(1)
	go func() { defer wg.Done(); errs[0] = withUnlockGate(context.Background(), isUnlocked.Load, unlock) }()
	<-entered
	wg.Add(1)
	go func() { defer wg.Done(); errs[1] = withUnlockGate(context.Background(), isUnlocked.Load, unlock) }()
	awaitContention(t, contention)
	close(release)
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("errs = %v", errs)
	}
	if n := prompts.Load(); n != 1 {
		t.Fatalf("prompts = %d, want 1", n)
	}
}

// A failed holder does not unlock; a cross-process waiter then prompts
// itself, never concurrently with the holder.
func TestUnlockGateWaiterPromptsAfterFailure(t *testing.T) {
	unlockGateTestDir(t)
	contention := waitForGateContention(t)
	var active, maxActive, prompts atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	unlock := func() error {
		n := active.Add(1)
		defer active.Add(-1)
		if n > maxActive.Load() {
			maxActive.Store(n)
		}
		if prompts.Add(1) == 1 {
			close(entered)
			<-release
			return errors.New("dismissed")
		}
		return nil
	}
	never := func() bool { return false }
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(1)
	go func() { defer wg.Done(); errs[0] = withUnlockGate(context.Background(), never, unlock) }()
	<-entered
	wg.Add(1)
	go func() { defer wg.Done(); errs[1] = withUnlockGate(context.Background(), never, unlock) }()
	awaitContention(t, contention)
	close(release)
	wg.Wait()
	if errs[0] == nil || errs[1] != nil {
		t.Fatalf("errs = %v, want [dismissed, nil]", errs)
	}
	if prompts.Load() != 2 || maxActive.Load() != 1 {
		t.Fatalf("prompts=%d maxActive=%d, want 2 and 1", prompts.Load(), maxActive.Load())
	}
}

// A waiter whose ctx ends stops waiting; the holder's prompt continues.
func TestUnlockGateWaiterCancel(t *testing.T) {
	unlockGateTestDir(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	holderDone := make(chan error, 1)
	never := func() bool { return false }
	go func() {
		holderDone <- withUnlockGate(context.Background(), never, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	called := false
	err := withUnlockGate(ctx, never, func() error { called = true; return nil })
	if !errors.Is(err, context.DeadlineExceeded) || called {
		t.Fatalf("waiter err=%v called=%v", err, called)
	}
	close(release)
	if err := <-holderDone; err != nil {
		t.Fatalf("holder err = %v", err)
	}
}

func TestUnlockGateAlreadyUnlockedSkipsPrompt(t *testing.T) {
	unlockGateTestDir(t)
	called := false
	err := withUnlockGate(context.Background(), func() bool { return true }, func() error { called = true; return nil })
	if err != nil || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
}

func TestUnlockGateRefusesSymlink(t *testing.T) {
	dir := unlockGateTestDir(t)
	rt := agentRuntimeDir()
	target := filepath.Join(dir, "elsewhere")
	if err := os.Symlink(target, filepath.Join(rt, unlockGateFile)); err != nil {
		t.Fatal(err)
	}
	called := false
	err := withUnlockGate(context.Background(), func() bool { return false }, func() error { called = true; return nil })
	if err == nil || called {
		t.Fatalf("err=%v called=%v, want refusal", err, called)
	}
	if _, serr := os.Lstat(target); !os.IsNotExist(serr) {
		t.Fatalf("symlink target was created")
	}
}
