package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// One unlock: `omaseal agent unlock` opens the store in every mode but lock,
// and opens the agent session in ask mode — never one without the other.

func setMode(t *testing.T, mode string) {
	t.Helper()
	if err := saveAgentPolicy(AgentPolicy{Mode: mode, SessionMinutes: 15}); err != nil {
		t.Fatal(err)
	}
}

func TestOpenModePanelUnlockOpensStore(t *testing.T) {
	clk, s := windowEnv(t, false)
	setMode(t, "open")
	if err := UnlockAgent(true); err != nil {
		t.Fatal(err)
	}
	if got := nativeSessionExpiry(t, s.runtimeDir); got != clk.t.Add(15*time.Minute).Unix() {
		t.Fatalf("native expiry %d, want %d", got, clk.t.Add(15*time.Minute).Unix())
	}
	// Open mode needs no agent session; the store unlock must still read.
	fresh := newNativeStoreAt(s.dir, s.runtimeDir)
	fresh.now = clk.now
	fresh.prompt = nil
	if err := fresh.Set("svc", "k", "v"); err != nil {
		t.Fatal(err)
	}
	if v, err := fresh.Get("svc", "k"); err != nil || v != "v" {
		t.Fatalf("read after open-mode unlock: %q, %v", v, err)
	}
}

func TestOpenModeWrongPassphraseSeedsNothing(t *testing.T) {
	_, s := windowEnv(t, false)
	setMode(t, "open")
	readPassphraseStdin = func() (string, error) { return "wrong", nil }
	if err := UnlockAgent(true); err == nil {
		t.Fatal("wrong passphrase must fail")
	}
	if _, err := os.Stat(filepath.Join(s.runtimeDir, nativeSessJSONFile)); !os.IsNotExist(err) {
		t.Fatalf("native session seeded on a wrong passphrase: %v", err)
	}
}

func TestOpenModePromptUnlockOpensStore(t *testing.T) {
	clk, s := windowEnv(t, false)
	setMode(t, "open")
	stubPresence(t, false, nil, errors.New("presence must not be needed: the passphrase is the proof"))
	oldTTY, oldGUI := stdinIsTTY, nativePromptGUI
	stdinIsTTY = func() bool { return false }
	nativePromptGUI = func(context.Context, string) (string, error) { return "win-pass", nil }
	t.Cleanup(func() { stdinIsTTY, nativePromptGUI = oldTTY, oldGUI })
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")
	if err := UnlockAgent(false); err != nil {
		t.Fatal(err)
	}
	if got := nativeSessionExpiry(t, s.runtimeDir); got != clk.t.Add(15*time.Minute).Unix() {
		t.Fatalf("native expiry %d, want %d", got, clk.t.Add(15*time.Minute).Unix())
	}
}

func TestLockModeRefusesBeforeReadingPassphrase(t *testing.T) {
	windowEnv(t, false)
	setMode(t, "lock")
	read := false
	readPassphraseStdin = func() (string, error) { read = true; return "win-pass", nil }
	if err := UnlockAgent(true); err == nil {
		t.Fatal("lock mode must refuse")
	}
	if read {
		t.Fatal("lock mode read the passphrase")
	}
}

func TestSecretServiceUnlockAlsoUnlocksKeyring(t *testing.T) {
	for _, mode := range []string{"ask", "open"} {
		t.Run(mode, func(t *testing.T) {
			setupAgentEnv(t)
			setMode(t, mode)
			stubPresence(t, true, nil, nil)
			oldStore := currentStore
			currentStore = ssStore{}
			t.Cleanup(func() { currentStore = oldStore })

			calls := 0
			oldUnlock := unlockKeyringCollection
			unlockKeyringCollection = func() error { calls++; return nil }
			t.Cleanup(func() { unlockKeyringCollection = oldUnlock })

			if err := UnlockAgent(false); err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatalf("keyring unlock calls = %d, want 1", calls)
			}
			_, ok := readSessionExpiry()
			if ok != (mode == "ask") {
				t.Fatalf("agent session present = %v in mode %s", ok, mode)
			}
		})
	}
}

func TestSecretServiceKeyringFailureOnlyWarns(t *testing.T) {
	setupAgentEnv(t)
	setMode(t, "ask")
	stubPresence(t, true, nil, nil)
	oldStore := currentStore
	currentStore = ssStore{}
	t.Cleanup(func() { currentStore = oldStore })
	oldUnlock := unlockKeyringCollection
	unlockKeyringCollection = func() error { return newError("keyring_unavailable", "omaseal doctor", errors.New("boom")) }
	t.Cleanup(func() { unlockKeyringCollection = oldUnlock })

	if err := UnlockAgent(false); err != nil {
		t.Fatalf("keyring failure must not fail the agent unlock: %v", err)
	}
	if _, ok := readSessionExpiry(); !ok {
		t.Fatal("agent session missing after a keyring warning")
	}
}
