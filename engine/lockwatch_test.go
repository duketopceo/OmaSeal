//go:build darwin

package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// stubWatchSeams installs fake helper discovery + runner and restores
// them on cleanup. runner receives the scripted stdout events.
func stubWatchSeams(t *testing.T, helperPath string, runner func(ctx context.Context, path string) (io.ReadCloser, func() error, error)) {
	t.Helper()
	oldFind := watchFindHelperFunc
	watchFindHelperFunc = func() string { return helperPath }
	oldRun := watchHelperRunFunc
	if runner != nil {
		watchHelperRunFunc = runner
	}
	t.Cleanup(func() {
		watchFindHelperFunc = oldFind
		watchHelperRunFunc = oldRun
	})
}

func TestWatchLockEventsUnavailableWithoutHelper(t *testing.T) {
	stubWatchSeams(t, "", nil)
	err := watchLockEvents(context.Background(), func(string) {})
	if !errors.Is(err, errLockwatchUnavailable) {
		t.Fatalf("missing helper: want errLockwatchUnavailable, got %v", err)
	}
}

func TestWatchLockEventsDispatchesLockAndSleep(t *testing.T) {
	var reasons []string
	stubWatchSeams(t, "/fake/helper", func(ctx context.Context, path string) (io.ReadCloser, func() error, error) {
		if path != "/fake/helper" {
			t.Fatalf("helper path not threaded through: %q", path)
		}
		r := io.NopCloser(strings.NewReader("unlock\nlock\nsleep\n"))
		wait := func() error { return errors.New("helper died") }
		return r, wait, nil
	})
	err := watchLockEvents(context.Background(), func(reason string) {
		reasons = append(reasons, reason)
	})
	if err == nil || !strings.Contains(err.Error(), "watch helper exited") {
		t.Fatalf("helper EOF should surface its exit error, got %v", err)
	}
	if len(reasons) != 2 || reasons[0] != "screen lock" || reasons[1] != "sleep" {
		t.Fatalf("want [screen lock sleep], got %v", reasons)
	}
}

func TestWatchLockEventsCleanExitStillFails(t *testing.T) {
	stubWatchSeams(t, "/fake/helper", func(ctx context.Context, path string) (io.ReadCloser, func() error, error) {
		return io.NopCloser(strings.NewReader("")), func() error { return nil }, nil
	})
	err := watchLockEvents(context.Background(), func(string) {})
	if err == nil {
		t.Fatal("helper exiting cleanly still means the watch is dead — expect error")
	}
}

func TestWatchLockEventsCtxCancel(t *testing.T) {
	stubWatchSeams(t, "/fake/helper", func(ctx context.Context, path string) (io.ReadCloser, func() error, error) {
		// Pipe that never produces lines and never closes.
		r, _ := io.Pipe()
		return r, func() error { return nil }, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- watchLockEvents(ctx, func(string) {}) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("clean ctx cancel should return nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watchLockEvents did not return after ctx cancel")
	}
}

func TestLockAllSessionsWipesAndDemotes(t *testing.T) {
	setupAgentEnv(t)
	// Seed an open-mode policy + a live session file.
	if err := SetAgentMode("open", 60, false); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	if err := writeSessionExpiry(time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	if err := lockAllSessions(); err != nil {
		t.Fatalf("lockAllSessions: %v", err)
	}
	p, err := loadAgentPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != "ask" {
		t.Fatalf("open mode must demote to ask after a lock event, got %q", p.Mode)
	}
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("agent session expiry must be wiped")
	}
}
