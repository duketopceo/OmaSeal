package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var errNotifyTest = errors.New("test error")

// setupNotifyEnv isolates config (XDG_CONFIG_HOME) and the debounce state
// file (XDG_STATE_HOME) into temp dirs and installs a counting
// notifyRunFunc double. Returns the fire counter.
func setupNotifyEnv(t *testing.T) *int64 {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	var calls int64
	old := notifyRunFunc
	notifyRunFunc = func(ctx context.Context, cmd string) error {
		atomic.AddInt64(&calls, 1)
		return nil
	}
	t.Cleanup(func() { notifyRunFunc = old })
	return &calls
}

func writeNotifyConfig(t *testing.T, body string) {
	t.Helper()
	if err := saveConfig(omasealConfig{Backend: "native"}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	if body != "" {
		if err := os.WriteFile(omasealConfigPath(), []byte(body), 0600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
}

func notifyStateFile(t *testing.T) string {
	t.Helper()
	path := notifyLockStatePath()
	if path == "" {
		t.Fatal("notifyLockStatePath returned empty under isolated XDG_STATE_HOME")
	}
	return path
}

func TestNotifyLockedUnset(t *testing.T) {
	calls := setupNotifyEnv(t)
	writeNotifyConfig(t, `{"backend":"native"}`)
	_ = newError("locked", "help", errNotifyTest)
	if got := atomic.LoadInt64(calls); got != 0 {
		t.Fatalf("notify_locked_cmd unset: expected 0 fires, got %d", got)
	}
}

func TestNotifyLockedFiresOncePerCooldown(t *testing.T) {
	calls := setupNotifyEnv(t)
	writeNotifyConfig(t, `{"backend":"native","notify_locked_cmd":"echo fired"}`)
	_ = newError("locked", "help", errNotifyTest)
	_ = newError("locked", "help", errNotifyTest)
	if got := atomic.LoadInt64(calls); got != 1 {
		t.Fatalf("expected exactly 1 fire inside cooldown, got %d", got)
	}
	if _, err := os.Stat(notifyStateFile(t)); err != nil {
		t.Fatalf("debounce state file missing: %v", err)
	}
}

func TestExpiredAskNotifies(t *testing.T) {
	mcpFixture(t)
	calls := setupNotifyEnv(t)
	writeNotifyConfig(t, `{"backend":"native","notify_locked_cmd":"echo fired"}`)
	if err := CheckAgentOperation("get"); codeFromError(err) != "agent_unauthorized" || atomic.LoadInt64(calls) != 1 {
		t.Fatalf("expired ask: %v, notifications=%d", err, *calls)
	}
}

func TestNotifyAgentLockedFires(t *testing.T) {
	calls := setupNotifyEnv(t)
	writeNotifyConfig(t, `{"backend":"native","notify_locked_cmd":"echo fired"}`)
	// agent_locked on a fresh env — proves the code itself fires, not
	// just that it isn't debounce-suppressed after a locked error.
	_ = newError("agent_locked", "help", errNotifyTest)
	if got := atomic.LoadInt64(calls); got != 1 {
		t.Fatalf("agent_locked should fire the notify hook, got %d", got)
	}
}

func TestNotifyLockedFiresAfterCooldown(t *testing.T) {
	calls := setupNotifyEnv(t)
	writeNotifyConfig(t, `{"backend":"native","notify_locked_cmd":"echo fired","notify_cooldown_minutes":1}`)
	// Backdate the debounce state beyond the cooldown.
	st := notifyLockState{LastFired: time.Now().Add(-2 * time.Minute).Unix()}
	data, _ := json.Marshal(st)
	path := notifyStateFile(t)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	_ = newError("locked", "help", errNotifyTest)
	if got := atomic.LoadInt64(calls); got != 1 {
		t.Fatalf("expired cooldown should fire, got %d calls", got)
	}
}

func TestNotifyLockedFailureStillReturnsLocked(t *testing.T) {
	setupNotifyEnv(t)
	writeNotifyConfig(t, `{"backend":"native","notify_locked_cmd":"false"}`)
	old := notifyRunFunc
	notifyRunFunc = func(ctx context.Context, cmd string) error {
		return context.DeadlineExceeded
	}
	t.Cleanup(func() { notifyRunFunc = old })
	err := newError("locked", "help", errNotifyTest)
	if codeFromError(err) != "locked" {
		t.Fatalf("notify failure must not change the error, got code %q", codeFromError(err))
	}
	// The debounce stamps before exec, so a failed notify is still inside
	// its cooldown — the window covers the attempt, not just successes.
	if _, statErr := os.Stat(notifyStateFile(t)); statErr != nil {
		t.Fatalf("debounce state should be stamped before the run: %v", statErr)
	}
}

func TestNotifyLockedIgnoresOtherCodes(t *testing.T) {
	calls := setupNotifyEnv(t)
	writeNotifyConfig(t, `{"backend":"native","notify_locked_cmd":"echo fired"}`)
	_ = newError("unlock_denied", "help", errNotifyTest)
	_ = newError("not_found", "help", errNotifyTest)
	if got := atomic.LoadInt64(calls); got != 0 {
		t.Fatalf("non-locked codes must not fire, got %d", got)
	}
}

func TestNotifyLockedCooldownZeroUsesDefault(t *testing.T) {
	calls := setupNotifyEnv(t)
	writeNotifyConfig(t, `{"backend":"native","notify_locked_cmd":"echo fired","notify_cooldown_minutes":0}`)
	_ = newError("locked", "help", errNotifyTest)
	_ = newError("locked", "help", errNotifyTest)
	if got := atomic.LoadInt64(calls); got != 1 {
		t.Fatalf("zero cooldown should fall back to default 15m debounce, got %d fires", got)
	}
}

func TestNotifyLockedStateFileMode(t *testing.T) {
	setupNotifyEnv(t)
	writeNotifyConfig(t, `{"backend":"native","notify_locked_cmd":"echo fired"}`)
	_ = newError("locked", "help", errNotifyTest)
	fi, err := os.Stat(notifyStateFile(t))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("state file mode = %o, want 0600", fi.Mode().Perm())
	}
	if data, err := os.ReadFile(notifyStateFile(t)); err != nil || !strings.Contains(string(data), "last_fired") {
		t.Fatalf("state file unreadable/malformed: %v", err)
	}
}
