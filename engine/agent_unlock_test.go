package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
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

// Open mode has nothing to fall back on: a store that stays locked is a
// failed unlock, not a warning.
func TestOpenModePromptFailureIsAnError(t *testing.T) {
	for name, prompt := range map[string]func(context.Context, string) (string, error){
		"empty":     func(context.Context, string) (string, error) { return "", nil },
		"cancelled": func(context.Context, string) (string, error) { return "", errors.New("cancelled") },
	} {
		t.Run(name, func(t *testing.T) {
			windowEnv(t, false)
			setMode(t, "open")
			oldTTY, oldGUI := stdinIsTTY, nativePromptGUI
			stdinIsTTY = func() bool { return false }
			nativePromptGUI = prompt
			t.Cleanup(func() { stdinIsTTY, nativePromptGUI = oldTTY, oldGUI })
			t.Setenv("WAYLAND_DISPLAY", "wayland-test")
			if err := UnlockAgent(false); err == nil {
				t.Fatal("open-mode unlock with no passphrase must fail")
			}
		})
	}
}

// The open-mode window starts when the passphrase is accepted, not before
// a slow prompt.
func TestOpenModeWindowStartsAfterPrompt(t *testing.T) {
	clk, s := windowEnv(t, false)
	setMode(t, "open")
	oldTTY, oldGUI := stdinIsTTY, nativePromptGUI
	stdinIsTTY = func() bool { return false }
	nativePromptGUI = func(context.Context, string) (string, error) {
		clk.t = clk.t.Add(20 * time.Minute) // longer than the 15m window
		return "win-pass", nil
	}
	t.Cleanup(func() { stdinIsTTY, nativePromptGUI = oldTTY, oldGUI })
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")
	if err := UnlockAgent(false); err != nil {
		t.Fatal(err)
	}
	if got, want := nativeSessionExpiry(t, s.runtimeDir), clk.t.Add(15*time.Minute).Unix(); got != want {
		t.Fatalf("native expiry %d, want %d (window must start after the prompt)", got, want)
	}
}

func TestOpenModeSecretServiceFailureIsAnError(t *testing.T) {
	setupAgentEnv(t)
	setMode(t, "open")
	oldStore := currentStore
	currentStore = ssStore{}
	t.Cleanup(func() { currentStore = oldStore })
	unlockKeyringCollection = func() error { return newError("keyring_unavailable", "omaseal doctor", errors.New("boom")) }
	if err := UnlockAgent(false); err == nil {
		t.Fatal("open-mode keyring unlock failure must fail the command")
	}
}

// liveNativeSession unlocks the store with a window distinct from the policy
// default (5 min vs 15) so "equal expiry" cannot pass by coincidence.
func liveNativeSession(t *testing.T, clk *winClock, s *nativeStore) time.Time {
	t.Helper()
	exp := clk.t.Add(5 * time.Minute)
	if err := s.unlockIdentity("win-pass", exp); err != nil {
		t.Fatal(err)
	}
	return exp
}

func countGUIPrompts(t *testing.T) *int {
	t.Helper()
	n := 0
	oldTTY, oldGUI := stdinIsTTY, nativePromptGUI
	stdinIsTTY = func() bool { return false }
	nativePromptGUI = func(context.Context, string) (string, error) { n++; return "win-pass", nil }
	t.Cleanup(func() { stdinIsTTY, nativePromptGUI = oldTTY, oldGUI })
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")
	return &n
}

func TestAskModeUnlockWithLiveNativeSessionSharesExpiry(t *testing.T) {
	clk, s := windowEnv(t, false)
	prompts := countGUIPrompts(t)
	want := liveNativeSession(t, clk, s)
	if err := UnlockAgent(false); err != nil {
		t.Fatal(err)
	}
	if *prompts != 0 {
		t.Fatalf("passphrase prompted %d times with the store already unlocked", *prompts)
	}
	got, ok := readSessionExpiry()
	if !ok || got.Unix() != want.Unix() {
		t.Fatalf("agent expiry %v (ok=%v), want native expiry %v", got, ok, want)
	}
	if n := nativeSessionExpiry(t, s.runtimeDir); n != want.Unix() {
		t.Fatalf("native expiry changed to %d, want %d", n, want.Unix())
	}
}

func TestOpenModeUnlockWithLiveNativeSessionPromptsZeroTimes(t *testing.T) {
	clk, s := windowEnv(t, false)
	setMode(t, "open")
	prompts := countGUIPrompts(t)
	want := liveNativeSession(t, clk, s)
	if err := UnlockAgent(false); err != nil {
		t.Fatal(err)
	}
	if *prompts != 0 {
		t.Fatalf("passphrase prompted %d times with the store already unlocked", *prompts)
	}
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("open mode wrote an agent session")
	}
	if n := nativeSessionExpiry(t, s.runtimeDir); n != want.Unix() {
		t.Fatalf("native expiry changed to %d, want %d", n, want.Unix())
	}
}

// With the store locked the gated loop still prompts once and seeds both
// windows from one expiry.
func TestAskModeUnlockLockedStorePromptsOnceUnderGate(t *testing.T) {
	_, s := windowEnv(t, false)
	prompts := countGUIPrompts(t)
	if err := UnlockAgent(false); err != nil {
		t.Fatal(err)
	}
	if *prompts != 1 {
		t.Fatalf("prompted %d times, want 1", *prompts)
	}
	got, ok := readSessionExpiry()
	if !ok || got.Unix() != nativeSessionExpiry(t, s.runtimeDir) {
		t.Fatalf("agent expiry %v (ok=%v) != native %d", got, ok, nativeSessionExpiry(t, s.runtimeDir))
	}
}

// --passphrase-stdin never takes the gate: it completes while another process
// holds it.
func TestPassphraseStdinIgnoresUnlockGate(t *testing.T) {
	_, s := windowEnv(t, false)
	release, err := acquireUnlockGate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan error, 1)
	go func() { done <- UnlockAgent(true) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second): // scrypt unwrap alone takes seconds
		t.Fatal("--passphrase-stdin blocked on the unlock gate")
	}
	nativeSessionExpiry(t, s.runtimeDir)
}

// An ask-mode window that ran out while the unlock waited (gate or prompt)
// is restarted for both sessions, never seeded already expired.
func TestAskModeUnlockRefreshesWindowExpiredDuringPrompt(t *testing.T) {
	clk, s := windowEnv(t, false)
	countGUIPrompts(t)
	nativePromptGUI = func(context.Context, string) (string, error) {
		clk.t = clk.t.Add(2 * time.Hour) // longer than any ask window
		return "win-pass", nil
	}
	if err := UnlockAgent(false); err != nil {
		t.Fatal(err)
	}
	got, ok := readSessionExpiry()
	native := nativeSessionExpiry(t, s.runtimeDir)
	if !ok || got.Unix() != native {
		t.Fatalf("agent expiry %v (ok=%v) != native %d", got, ok, native)
	}
	if native <= clk.t.Unix() {
		t.Fatalf("native session seeded already expired: %d <= now %d", native, clk.t.Unix())
	}
}

// captureStderr runs fn with os.Stderr redirected and returns what it wrote.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	func() {
		defer func() { os.Stderr = old; w.Close() }()
		fn()
	}()
	return <-done
}

// `agent unlock` on a TTY waits its turn behind another open prompt, says so,
// and gives up with unlock_pending without reading a passphrase.
func TestUnlockAgentTTYWaitsOnGate(t *testing.T) {
	windowEnv(t, false)
	shortGateWait(t, 50*time.Millisecond)
	read := 0
	oldPrompt := readPassphraseTTY
	readPassphraseTTY = func(string) (string, error) { read++; return "win-pass", nil }
	t.Cleanup(func() { readPassphraseTTY = oldPrompt })

	release, err := acquireUnlockGate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var uerr error
	out := captureStderr(t, func() { uerr = UnlockAgent(false) })
	if codeFromError(uerr) != "unlock_pending" {
		t.Fatalf("UnlockAgent = %v, want unlock_pending", uerr)
	}
	if read != 0 {
		t.Fatalf("read the passphrase %d times while another prompt was open", read)
	}
	if !strings.Contains(out, "waiting for another OmaSeal unlock prompt") {
		t.Fatalf("no waiting notice on stderr: %q", out)
	}
}

// The panel/GUI path in ask mode has already armed the agent session when it
// reaches the gate; giving up keeps that session (as a failed store prompt
// does), warns, and returns unlock_pending.
func TestAskModeGUIUnlockGateTimeoutKeepsSession(t *testing.T) {
	windowEnv(t, false)
	prompts := countGUIPrompts(t)
	shortGateWait(t, 50*time.Millisecond)

	release, err := acquireUnlockGate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var uerr error
	out := captureStderr(t, func() { uerr = UnlockAgent(false) })
	if codeFromError(uerr) != "unlock_pending" {
		t.Fatalf("UnlockAgent = %v, want unlock_pending", uerr)
	}
	if *prompts != 0 {
		t.Fatalf("prompted %d times while another prompt was open", *prompts)
	}
	if _, ok := readSessionExpiry(); !ok {
		t.Fatal("ask-mode agent session was dropped on unlock_pending")
	}
	if !strings.Contains(out, "unlock_pending") {
		t.Fatalf("no unlock_pending warning on stderr: %q", out)
	}
}
