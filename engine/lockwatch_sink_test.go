package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

// captureLog redirects the std logger so a test can assert WriteLog lines.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

func seedLiveSession(t *testing.T) {
	t.Helper()
	if err := SetAgentMode("open", 60, false); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	if err := writeSessionExpiry(time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("seed session: %v", err)
	}
}

func setKeepUnlocked(t *testing.T, v bool) {
	t.Helper()
	if err := saveConfig(omasealConfig{Backend: "native", KeepUnlockedOnScreenLock: v}); err != nil {
		t.Fatalf("save config: %v", err)
	}
}

func TestLockwatchSinkScreenLockWipesByDefault(t *testing.T) {
	setupAgentEnv(t)
	seedLiveSession(t)
	lockwatchSink(lockKindScreen, "screen lock")
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("screen lock with the setting absent must wipe the session")
	}
}

func TestLockwatchSinkScreenLockKeepsWhenOptedIn(t *testing.T) {
	setupAgentEnv(t)
	seedLiveSession(t)
	setKeepUnlocked(t, true)
	buf := captureLog(t)
	lockwatchSink(lockKindScreen, "screen lock")
	if _, ok := readSessionExpiry(); !ok {
		t.Fatal("screen lock with keep_unlocked_on_screen_lock must keep the session")
	}
	if !strings.Contains(buf.String(), "lockwatch: screen lock — kept unlocked (keep_unlocked_on_screen_lock)") {
		t.Fatalf("skip not logged, got %q", buf.String())
	}
}

func TestLockwatchSinkSleepWipesEvenWhenOptedIn(t *testing.T) {
	setupAgentEnv(t)
	seedLiveSession(t)
	setKeepUnlocked(t, true)
	lockwatchSink(lockKindSleep, "suspend")
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("sleep must relock even with keep_unlocked_on_screen_lock")
	}
}

func TestLockwatchSinkConfigErrorMeansRelock(t *testing.T) {
	setupAgentEnv(t)
	seedLiveSession(t)
	if err := os.MkdirAll(filepath.Dir(omasealConfigPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(omasealConfigPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockwatchSink(lockKindScreen, "screen lock")
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("a config load error must fall back to relocking")
	}
}

func TestConfigKeepUnlockedOnScreenLockRoundTrips(t *testing.T) {
	setupAgentEnv(t)
	setKeepUnlocked(t, true)
	data, err := os.ReadFile(omasealConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"keep_unlocked_on_screen_lock": true`) {
		t.Fatalf("key not written: %s", data)
	}
	cfg, err := loadConfig()
	if err != nil || !cfg.KeepUnlockedOnScreenLock {
		t.Fatalf("round-trip failed: %+v %v", cfg, err)
	}
	setKeepUnlocked(t, false)
	data, _ = os.ReadFile(omasealConfigPath())
	if strings.Contains(string(data), "keep_unlocked_on_screen_lock") {
		t.Fatalf("false must be omitted: %s", data)
	}
}
