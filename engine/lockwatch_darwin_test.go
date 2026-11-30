//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

// stubWatchSeams installs fake helper discovery + runner and restores
// them on cleanup. runner receives the scripted stdout events.
func stubWatchSeams(t *testing.T, helperPath string, runner func(ctx context.Context, path string) (io.ReadCloser, io.Writer, func() error, error)) {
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
	err := watchLockEvents(context.Background(), func(lockKind, string) {})
	if !errors.Is(err, errLockwatchUnavailable) {
		t.Fatalf("missing helper: want errLockwatchUnavailable, got %v", err)
	}
}

func TestWatchLockEventsDispatchesLockAndSleep(t *testing.T) {
	var reasons []string
	stubWatchSeams(t, "/fake/helper", func(ctx context.Context, path string) (io.ReadCloser, io.Writer, func() error, error) {
		if path != "/fake/helper" {
			t.Fatalf("helper path not threaded through: %q", path)
		}
		r := io.NopCloser(strings.NewReader("unlock\nlock\nsleep\n"))
		wait := func() error { return errors.New("helper died") }
		return r, nil, wait, nil
	})
	err := watchLockEvents(context.Background(), func(k lockKind, reason string) {
		reasons = append(reasons, fmt.Sprintf("%d:%s", k, reason))
	})
	if err == nil || !strings.Contains(err.Error(), "watch helper exited") {
		t.Fatalf("helper EOF should surface its exit error, got %v", err)
	}
	// lock and sleep lines each trigger onLock; unlock does not. Values
	// carry the WriteLog provenance for the two OS events.
	if len(reasons) != 2 || reasons[0] != fmt.Sprintf("%d:screen lock", lockKindScreen) || reasons[1] != fmt.Sprintf("%d:sleep", lockKindSleep) {
		t.Fatalf("want [screen lock sleep], got %v", reasons)
	}
}

func TestWatchLockEventsHelperStartError(t *testing.T) {
	fired := false
	stubWatchSeams(t, "/fake/helper", func(ctx context.Context, path string) (io.ReadCloser, io.Writer, func() error, error) {
		return nil, nil, nil, errors.New("exec refused")
	})
	err := watchLockEvents(context.Background(), func(lockKind, string) { fired = true })
	if err == nil || !strings.Contains(err.Error(), "watch helper start") {
		t.Fatalf("start failure should surface wrapped, got %v", err)
	}
	if fired {
		t.Fatal("onLock fired without any helper output")
	}
}

func TestWatchLockEventsCleanExitStillFails(t *testing.T) {
	stubWatchSeams(t, "/fake/helper", func(ctx context.Context, path string) (io.ReadCloser, io.Writer, func() error, error) {
		return io.NopCloser(strings.NewReader("")), nil, func() error { return nil }, nil
	})
	err := watchLockEvents(context.Background(), func(lockKind, string) {})
	if err == nil {
		t.Fatal("helper exiting cleanly still means the watch is dead — expect error")
	}
}

func TestWatchLockEventsCtxCancel(t *testing.T) {
	stubWatchSeams(t, "/fake/helper", func(ctx context.Context, path string) (io.ReadCloser, io.Writer, func() error, error) {
		// Pipe that never produces lines and never closes.
		r, _ := io.Pipe()
		return r, nil, func() error { return nil }, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- watchLockEvents(ctx, func(lockKind, string) {}) }()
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
