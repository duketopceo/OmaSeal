package main

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestDesktopLockOrdersFinalClear(t *testing.T) {
	mcpFixture(t)
	release, err := acquireUnlockGate(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	contended := waitForGateContention(t)
	done := make(chan error, 1)
	go func() { done <- lockAllSessions() }()
	select {
	case <-contended:
	case e := <-done:
		release()
		t.Fatalf("lock returned during outstanding commit: %v", e)
	case <-time.After(3 * time.Second):
		release()
		t.Fatal("lock did not coordinate")
	}
	err = writeSessionExpiry(time.Now().Add(time.Hour))
	release()
	if e := <-done; e != nil || err != nil {
		t.Fatalf("commit=%v lock=%v", err, e)
	}
	if sessionReady() {
		t.Fatal("lock left a shared session active")
	}
}

func TestDesktopCleanupRespectsNewPresenter(t *testing.T) {
	mcpFixture(t)
	p := AgentPolicy{Mode: "ask", PromptRoute: "desktop", SessionMinutes: 30}
	if err := saveAgentPolicy(p); err != nil {
		t.Fatal(err)
	}
	old := askDesktop
	t.Cleanup(func() { askDesktop = old })
	held := make(chan func(), 1)
	askDesktop = func(ctx context.Context, _ AgentPolicy, _ bool) error {
		release, e := acquireUnlockGate(ctx, nil)
		if e != nil {
			return e
		}
		held <- release
		return errPromptCancelled
	}
	contended := waitForGateContention(t)
	done := make(chan error, 1)
	go func() { done <- requestDesktop(p, true) }()
	var release func()
	select {
	case release = <-held:
	case e := <-done:
		t.Fatal(e)
	case <-time.After(3 * time.Second):
		t.Fatal("no presenter")
	}
	select {
	case <-contended:
	case <-done:
		release()
		t.Fatal("cleanup did not take election lock")
	case <-time.After(3 * time.Second):
		release()
		t.Fatal("cleanup stalled")
	}
	err := atomicWriteSharedFile(requestPath(), nil, 0600)
	release()
	if e := <-done; !errors.Is(e, errPromptCancelled) || err != nil {
		t.Fatalf("cancel=%v replace=%v", e, err)
	}
	if !requestPending() {
		t.Fatal("new presenter cancelled")
	}
	if _, e := os.Stat(requestPath() + ".declined"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("stale cooldown")
	}
}
