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
	go func() { defer wg.Done(); errs[0] = withUnlockGate(context.Background(), nil, isUnlocked.Load, unlock) }()
	<-entered
	wg.Add(1)
	go func() { defer wg.Done(); errs[1] = withUnlockGate(context.Background(), nil, isUnlocked.Load, unlock) }()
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
	go func() { defer wg.Done(); errs[0] = withUnlockGate(context.Background(), nil, never, unlock) }()
	<-entered
	wg.Add(1)
	go func() { defer wg.Done(); errs[1] = withUnlockGate(context.Background(), nil, never, unlock) }()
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
		holderDone <- withUnlockGate(context.Background(), nil, never, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	called := false
	err := withUnlockGate(ctx, nil, never, func() error { called = true; return nil })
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
	err := withUnlockGate(context.Background(), nil, func() bool { return true }, func() error { called = true; return nil })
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
	err := withUnlockGate(context.Background(), nil, func() bool { return false }, func() error { called = true; return nil })
	if err == nil || called {
		t.Fatalf("err=%v called=%v, want refusal", err, called)
	}
	if _, serr := os.Lstat(target); !os.IsNotExist(serr) {
		t.Fatalf("symlink target was created")
	}
}

// shortGateWait bounds a waiter's gate wait for a test.
func shortGateWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := unlockGateMaxWait
	unlockGateMaxWait = d
	t.Cleanup(func() { unlockGateMaxWait = old })
}

// A waiter behind a prompt nobody answers is told once and gives up with
// unlock_pending after the bounded wait, without prompting.
func TestUnlockGateWaiterGivesUpWithNotice(t *testing.T) {
	unlockGateTestDir(t)
	shortGateWait(t, 40*time.Millisecond)
	release, err := acquireUnlockGate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var notices atomic.Int32
	called := false
	start := time.Now()
	err = withUnlockGate(context.Background(), func() { notices.Add(1) },
		func() bool { return false },
		func() error { called = true; return nil })
	if code := codeFromError(err); code != "unlock_pending" {
		t.Fatalf("err=%v code=%s, want unlock_pending", err, code)
	}
	if called {
		t.Fatal("waiter prompted after giving up")
	}
	if n := notices.Load(); n != 1 {
		t.Fatalf("notices = %d, want 1", n)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("waiter took %v, want about the bounded wait", time.Since(start))
	}
}

// A waiter that gets the gate within the bound proceeds as before, and was
// told once that it waited.
func TestUnlockGateWaiterNoticeThenProceeds(t *testing.T) {
	unlockGateTestDir(t)
	contended := waitForGateContention(t)
	release, err := acquireUnlockGate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var notices atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- withUnlockGate(context.Background(), func() { notices.Add(1) },
			func() bool { return false }, func() error { return nil })
	}()
	awaitContention(t, contended)
	release()
	if err := <-done; err != nil {
		t.Fatalf("waiter err = %v", err)
	}
	if n := notices.Load(); n != 1 {
		t.Fatalf("notices = %d, want 1", n)
	}
}

// An uncontended acquire never announces a wait.
func TestUnlockGateUncontendedNoNotice(t *testing.T) {
	unlockGateTestDir(t)
	noticed := false
	if err := withUnlockGate(context.Background(), func() { noticed = true },
		func() bool { return false }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if noticed {
		t.Fatal("notice fired without contention")
	}
}

// A waiter that gives up finds the store was unlocked meanwhile by a path
// that skips the gate (the panel's --passphrase-stdin): it succeeds instead
// of reporting unlock_pending, and never prompts.
func TestUnlockGateGiveUpRechecksUnlocked(t *testing.T) {
	unlockGateTestDir(t)
	shortGateWait(t, 40*time.Millisecond)
	release, err := acquireUnlockGate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var unlockedNow atomic.Bool
	called := false
	err = withUnlockGate(context.Background(), func() { unlockedNow.Store(true) }, // unlocked out of band while waiting
		unlockedNow.Load,
		func() error { called = true; return nil })
	if err != nil || called {
		t.Fatalf("err=%v called=%v, want nil and no prompt", err, called)
	}
}
