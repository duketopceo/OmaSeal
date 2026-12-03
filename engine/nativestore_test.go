package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Concurrent first-inits must serialize under the flock — the loser adopts
// the winner's identity. A mismatched identity.age/identity.pub pair would
// encrypt to a key nobody can unwrap: silent, permanent data loss.
func TestNativeInitRace(t *testing.T) {
	oldTTY := stdinIsTTY
	stdinIsTTY = func() bool { return true }
	t.Cleanup(func() { stdinIsTTY = oldTTY })
	dir := t.TempDir()
	rt := t.TempDir()
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := newNativeStoreAt(dir, rt)
			s.prompt = func(string) (string, error) { return "race-pass", nil }
			if err := s.Set("svc", "k"+strconv.Itoa(i), "v"); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent init/Set: %v", err)
	}
	// A fresh instance unlocked with the winning passphrase must read every
	// item — proves identity.age and identity.pub describe the same key.
	s := newNativeStoreAt(dir, rt)
	s.prompt = func(string) (string, error) { return "race-pass", nil }
	for i := 0; i < n; i++ {
		if _, err := s.Get("svc", "k"+strconv.Itoa(i)); err != nil {
			t.Fatalf("read item %d after race: %v", i, err)
		}
	}
}

// Torn init (identity.age present, identity.pub gone — crash mid-init)
// self-heals by unwrapping the identity and rewriting the pub file.
func TestNativeHealPub(t *testing.T) {
	s, dir := nativeTestStore(t)
	initNative(t, s, "heal-pass")
	if err := os.Remove(filepath.Join(dir, nativePubFile)); err != nil {
		t.Fatal(err)
	}
	s2 := newNativeStoreAt(dir, t.TempDir())
	s2.prompt = func(string) (string, error) { return "heal-pass", nil }
	if err := s2.Set("a", "b", "c"); err != nil {
		t.Fatalf("Set after torn init: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, nativePubFile)); err != nil {
		t.Fatal("identity.pub was not rewritten by heal path")
	}
	if got, err := s2.Get("a", "b"); err != nil || got != "c" {
		t.Fatalf("read after heal: got=%q err=%v", got, err)
	}
}

// nativeTestStore returns a store rooted in temp dirs with an injectable
// prompt — tests set prompt to drive init/unlock without a TTY.
func nativeTestStore(t *testing.T) (*nativeStore, string) {
	t.Helper()
	// initFresh refuses to write without a TTY — tests stand in for one.
	oldTTY := stdinIsTTY
	stdinIsTTY = func() bool { return true }
	t.Cleanup(func() { stdinIsTTY = oldTTY })
	// newError's locked-notify hook resolves the real config + debounce
	// state — isolate XDG so locked-error tests never read the user's
	// config.json or stamp the real notify-lock.json. Fixtures like
	// setupAgentEnv already point XDG into os.TempDir; a value anywhere
	// else (including a developer's exported XDG_*) is treated as real.
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME"} {
		if v := os.Getenv(k); v == "" || !strings.HasPrefix(v, os.TempDir()) {
			t.Setenv(k, t.TempDir())
		}
	}
	// The unlock gate's lock file lives in agentRuntimeDir(); keep it off the
	// developer's real runtime dir.
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	dir := t.TempDir()
	rt := t.TempDir()
	return newNativeStoreAt(dir, rt), dir
}

func initNative(t *testing.T, s *nativeStore, pass string) {
	t.Helper()
	s.prompt = func(string) (string, error) { return pass, nil }
	if err := s.Set("svc", "acct", "seed"); err != nil {
		t.Fatalf("init via Set: %v", err)
	}
}

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func nativeDigests(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		out[e.Name()] = fileDigest(t, filepath.Join(dir, e.Name()))
	}
	return out
}

// I1: Set works while locked — the write path never needs the identity.
func TestNativeSetWhileLocked(t *testing.T) {
	s, dir := nativeTestStore(t)
	initNative(t, s, "test-pass")
	s.clearNativeSession() // genuinely locked: no memory identity, no session
	s.prompt = nil         // and no prompt path

	if err := s.Set("svc", "other", "v2"); err != nil {
		t.Fatalf("locked Set: %v", err)
	}
	if _, err := s.Get("svc", "other"); !errors.Is(err, errNativeLocked) {
		t.Fatalf("locked Get should fail locked, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "store.json")); err != nil {
		t.Fatalf("store.json missing after locked write: %v", err)
	}
}

// I2: a wrong passphrase is a failed read — no file is ever written.
func TestNativeBadUnlockNeverWrites(t *testing.T) {
	s, dir := nativeTestStore(t)
	initNative(t, s, "right-pass")
	s.identity.Store(nil)

	before := nativeDigests(t, dir)
	for i := 0; i < 5; i++ {
		err := s.unlockIdentity("wrong-pass", s.now().Add(time.Minute))
		if err == nil {
			t.Fatal("wrong passphrase unlocked the identity")
		}
	}
	after := nativeDigests(t, dir)
	for name, d := range before {
		if after[name] != d {
			t.Fatalf("%s mutated by failed unlock: %s -> %s", name, d[:8], after[name][:8])
		}
	}
	if len(after) != len(before) {
		t.Fatalf("failed unlock created/removed files: %v vs %v", before, after)
	}
}

// I3: a crash mid-write (orphaned .tmp) leaves the store coherent.
func TestNativeCrashCoherence(t *testing.T) {
	s, dir := nativeTestStore(t)
	initNative(t, s, "test-pass")
	if err := s.Set("a", "1", "v1"); err != nil {
		t.Fatal(err)
	}
	// Simulate a torn write: leftover temp next to the real file.
	tmp := filepath.Join(dir, "store.json.tmp")
	if err := os.WriteFile(tmp, []byte(`{"items":{`), 0600); err != nil { // deliberately truncated JSON
		t.Fatal(err)
	}
	got, err := s.Get("a", "1")
	if err != nil || got != "v1" {
		t.Fatalf("read after crash artifact: got=%q err=%v", got, err)
	}
	// Next successful write removes the orphan via rename.
	if err := s.Set("a", "2", "v2"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("orphaned .tmp should be consumed by the next rename")
	}
}

// I4: concurrent writers serialize under flock — zero lost writes.
func TestNativeConcurrentWriters(t *testing.T) {
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")

	const n = 40
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := s.Set("svc", "acct-"+strconv.Itoa(i), "v"); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Set: %v", err)
	}
	d, err := s.read()
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Items) != n+1 { // n + the init seed
		t.Fatalf("lost writes: want %d items, got %d", n+1, len(d.Items))
	}
}

// I5: a ciphertext transplanted under a forged name fails the envelope check.
func TestNativeTamperEvidence(t *testing.T) {
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	if err := s.Set("real", "key", "secret-value"); err != nil {
		t.Fatal(err)
	}
	d, _ := s.read()
	d.Items["forged/name"] = d.Items["real/key"]
	raw, _ := json.Marshal(d)
	if err := os.WriteFile(filepath.Join(s.dir, "store.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("forged", "name"); err == nil || !strings.Contains(codeFromError(err), "tamper") {
		t.Fatalf("transplanted ciphertext should fail tamper check, got %v", err)
	}
	// The original still reads fine.
	s.prompt = func(string) (string, error) { return "test-pass", nil }
	s.identity.Store(nil)
	if got, err := s.Get("real", "key"); err != nil || got != "secret-value" {
		t.Fatalf("legit value after tamper test: got=%q err=%v", got, err)
	}
}

// `omaseal agent unlock` calls unlockIdentity on a store that never ran
// ensureInit — it must load the wrapped blob itself (regression: nil
// identityEnc produced "parsing age header: file is empty").
func TestUnlockIdentityLazyLoadsBlob(t *testing.T) {
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	if err := s.Set("svc", "k", "v"); err != nil {
		t.Fatal(err)
	}

	s2 := newNativeStoreAt(s.dir, s.runtimeDir)
	s2.prompt = nil
	if s2.identityEnc != nil {
		t.Fatal("precondition: fresh store has no identityEnc")
	}
	if err := s2.unlockIdentity("test-pass", s2.now().Add(time.Minute)); err != nil {
		t.Fatalf("unlockIdentity on un-initialized store: %v", err)
	}
	if got, err := s2.Get("svc", "k"); err != nil || got != "v" {
		t.Fatalf("get after lazy unlock: got=%q err=%v", got, err)
	}
}

// Session: unlock seeds tmpfs files; a fresh store instance unwraps from
// them without the passphrase; expiry locks again.
func TestNativeSessionIdentity(t *testing.T) {
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	if err := s.Set("svc", "k", "v"); err != nil {
		t.Fatal(err)
	}
	exp := s.now().Add(10 * time.Minute)
	if err := s.unlockIdentity("test-pass", exp); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	// New process shape: fresh instance, no memory, no prompt.
	s2 := newNativeStoreAt(s.dir, s.runtimeDir)
	s2.prompt = nil
	got, err := s2.Get("svc", "k")
	if err != nil || got != "v" {
		t.Fatalf("session-unlocked Get: got=%q err=%v", got, err)
	}

	// Expired session → locked, not a prompt.
	past := s.now().Add(-time.Minute)
	s3 := newNativeStoreAt(s.dir, s.runtimeDir)
	s3.prompt = nil
	s3.now = func() time.Time { return past.Add(2 * time.Hour) }
	if _, err := s3.Get("svc", "k"); !errors.Is(err, errNativeLocked) {
		t.Fatalf("expired session should be locked, got %v", err)
	}

	// Expiry scrubs the session pair — key material must not linger.
	if _, err := os.Stat(filepath.Join(s.runtimeDir, nativeSessJSONFile)); !os.IsNotExist(err) {
		t.Fatal("expired session json should be removed")
	}
	if _, err := os.Stat(filepath.Join(s.runtimeDir, nativeSessAgeFile)); !os.IsNotExist(err) {
		t.Fatal("expired session age should be removed")
	}

	// clearNativeSession drops the runtime files.
	if err := s2.clearNativeSession(); err != nil {
		t.Fatalf("clearNativeSession: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.runtimeDir, nativeSessJSONFile)); !os.IsNotExist(err) {
		t.Fatal("session json should be removed on clear")
	}
}

// Non-TTY / no-prompt Get reports the locked error with the unlock hint.
func TestNativeLockedErrorCode(t *testing.T) {
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	s.identity.Store(nil)
	s.prompt = nil
	if err := os.RemoveAll(s.runtimeDir); err != nil {
		t.Fatal(err)
	}
	s.runtimeDir = t.TempDir()
	if err := s.Set("svc", "k2", "v"); err != nil {
		t.Fatal(err)
	}
	_, err := s.Get("svc", "k2")
	if err == nil || codeFromError(err) != "locked" {
		t.Fatalf("want locked code, got %v", err)
	}
}

// Uninitialized store on a non-TTY path fails with the init hint — agents
// can never conjure the store.
func TestNativeUninitializedNonTTY(t *testing.T) {
	s, _ := nativeTestStore(t)
	s.prompt = nil
	if err := s.Set("svc", "a", "v"); err == nil || codeFromError(err) != "store_uninitialized" {
		t.Fatalf("want store_uninitialized, got %v", err)
	}
}

// Wrong passphrase via the prompt path surfaces as unlock_denied, never a write.
func TestNativePromptWrongPass(t *testing.T) {
	s, dir := nativeTestStore(t)
	initNative(t, s, "right")
	s.identity.Store(nil)
	_ = os.RemoveAll(s.runtimeDir)
	s.runtimeDir = t.TempDir()
	s.prompt = func(string) (string, error) { return "wrong", nil }

	if err := s.Set("x", "y", "z"); err != nil {
		t.Fatal(err) // Set still works — public key only
	}
	before := nativeDigests(t, dir)
	if _, err := s.Get("x", "y"); err == nil || codeFromError(err) != "unlock_denied" {
		t.Fatalf("want unlock_denied, got %v", err)
	}
	after := nativeDigests(t, dir)
	for name, d := range before {
		if after[name] != d {
			t.Fatalf("%s mutated by denied unlock", name)
		}
	}
}

// The panel's Unlock button and other no-TTY GUI callers reach
// nativePassphrasePrompt without a terminal — a masked GUI prompter must
// serve them, and headless pipes must stay fail-closed.
func TestNativePassphrasePromptFallsBackToGUI(t *testing.T) {
	oldTTY, oldGUI := stdinIsTTY, nativePromptGUI
	stdinIsTTY = func() bool { return false }
	t.Cleanup(func() { stdinIsTTY, nativePromptGUI = oldTTY, oldGUI })
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")
	t.Setenv("DISPLAY", "")

	var gotDesc string
	nativePromptGUI = func(_ context.Context, desc string) (string, error) {
		gotDesc = desc
		return "gui-pass", nil
	}
	got, err := nativePassphrasePrompt("OmaSeal passphrase")
	if err != nil || got != "gui-pass" {
		t.Fatalf("prompt = %q, %v; want gui-pass", got, err)
	}
	if !strings.Contains(gotDesc, "OmaSeal passphrase") || !strings.Contains(gotDesc, "requested by") {
		t.Errorf("desc %q missing label or requester", gotDesc)
	}
}

// A dismissed or failed GUI prompt propagates its error — the caller warns
// and the store stays locked rather than pretending an unlock happened.
func TestNativePassphrasePromptGUIError(t *testing.T) {
	oldTTY, oldGUI := stdinIsTTY, nativePromptGUI
	stdinIsTTY = func() bool { return false }
	t.Cleanup(func() { stdinIsTTY, nativePromptGUI = oldTTY, oldGUI })
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")
	t.Setenv("DISPLAY", "")

	nativePromptGUI = func(context.Context, string) (string, error) {
		return "", errPromptCancelled
	}
	if _, err := nativePassphrasePrompt("x"); !errors.Is(err, errPromptCancelled) {
		t.Fatalf("err = %v, want errPromptCancelled propagated", err)
	}
}

// No TTY and no graphical session: the locked path. Agents over pipes and
// headless shells must not block or spawn anything.
func TestNativePassphrasePromptHeadless(t *testing.T) {
	oldTTY, oldGUI := stdinIsTTY, nativePromptGUI
	stdinIsTTY = func() bool { return false }
	t.Cleanup(func() { stdinIsTTY, nativePromptGUI = oldTTY, oldGUI })
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")

	called := false
	nativePromptGUI = func(context.Context, string) (string, error) {
		called = true
		return "should-not-run", nil
	}
	if _, err := nativePassphrasePrompt("x"); err == nil || !strings.Contains(err.Error(), "no tty") {
		t.Fatalf("err = %v, want 'no tty'", err)
	}
	if called {
		t.Fatal("GUI prompt ran in a headless session")
	}
}

// Implicit unlock-on-read never prompts non-TTY callers — even in a graphical
// session. This is the regression guard for the panel's background
// `omaseal list` spawning a surprise passphrase dialog during unlock.
func TestEnsureIdentityNeverGUIPrompts(t *testing.T) {
	s, dir := nativeTestStore(t)
	initNative(t, s, "gui-pass")

	oldTTY, oldGUI := stdinIsTTY, nativePromptGUI
	stdinIsTTY = func() bool { return false }
	called := false
	nativePromptGUI = func(context.Context, string) (string, error) {
		called = true
		return "gui-pass", nil
	}
	t.Cleanup(func() { stdinIsTTY, nativePromptGUI = oldTTY, oldGUI })
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")

	// Fresh process: no in-memory identity, no live session in rt.
	fresh := newNativeStoreAt(dir, t.TempDir())
	if _, err := fresh.Get("svc", "acct"); err == nil || codeFromError(err) != "locked" {
		t.Fatalf("Get = %v, want locked", err)
	}
	if called {
		t.Fatal("ensureIdentity spawned a GUI prompt for a non-TTY caller")
	}
}

// One unlock unlocks both windows: a passphrase-verified store unlock via
// the ensureIdentity prompt path (GUI prompt, TTY prompt — anywhere but
// `agent unlock` itself) must also mint the agent session in ask mode.
func TestStorePromptUnlockMintsAgentSession(t *testing.T) {
	setupAgentEnv(t)
	askPolicy(t, false)
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	s.clearNativeSession()
	prompts := 0
	s.prompt = func(string) (string, error) { prompts++; return "test-pass", nil }

	if _, err := s.Get("svc", "acct"); err != nil {
		t.Fatalf("prompt unlock via Get: %v", err)
	}
	if prompts != 1 {
		t.Fatalf("prompted %d times, want exactly 1", prompts)
	}
	exp, ok := readSessionExpiry()
	if !ok {
		t.Fatal("store unlock did not mint the agent session")
	}
	if exp.Before(time.Now().UTC().Add(14 * time.Minute)) {
		t.Fatalf("agent session expiry too soon: %v", exp)
	}
}

// Mode "lock" still denies agents — a store unlock must not arm them.
func TestStorePromptUnlockSkipsAgentSessionInLockMode(t *testing.T) {
	setupAgentEnv(t)
	if err := saveAgentPolicy(AgentPolicy{Mode: "lock", SessionMinutes: 15}); err != nil {
		t.Fatalf("save policy: %v", err)
	}
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	s.clearNativeSession()

	if _, err := s.Get("svc", "acct"); err != nil {
		t.Fatalf("store unlock: %v", err)
	}
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("lock mode minted an agent session")
	}
}

// An unlock is a fresh presence proof: it replaces any existing agent session
// (even a longer one) so both windows end at the same instant. Deliberate
// change from the old never-shrink rule, which let the agent window outlive
// the native one.
func TestStorePromptUnlockReplacesExistingSession(t *testing.T) {
	setupAgentEnv(t)
	askPolicy(t, false)
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	s.clearNativeSession()

	long := time.Now().UTC().Add(48 * time.Hour)
	if err := writeSessionExpiry(long); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	if _, err := s.Get("svc", "acct"); err != nil {
		t.Fatalf("store unlock: %v", err)
	}
	exp, _ := readSessionExpiry()
	if exp.Unix() >= long.Unix() {
		t.Fatalf("unlock kept the stale long session: %v", exp)
	}
	if nat := nativeSessionExpiry(t, s.runtimeDir); nat != exp.Unix() {
		t.Fatalf("native %d != agent %d", nat, exp.Unix())
	}
}

// U3/AE3: a request that waits behind another unlock re-checks once it holds
// the gate; the holder seeded the session, so it never prompts.
func TestEnsureIdentityWaitsForGateThenSkipsPrompt(t *testing.T) {
	setupAgentEnv(t)
	askPolicy(t, false)
	old := unlockGatePoll
	unlockGatePoll = 5 * time.Millisecond
	t.Cleanup(func() { unlockGatePoll = old })
	s, dir := nativeTestStore(t)
	initNative(t, s, "test-pass")
	s.clearNativeSession()
	var prompts atomic.Int32
	s.prompt = func(string) (string, error) { prompts.Add(1); return "test-pass", nil }
	contention := waitForGateContention(t)

	release, err := acquireUnlockGate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := s.Get("svc", "acct"); done <- err }()
	awaitContention(t, contention)
	select {
	case err := <-done:
		t.Fatalf("Get returned while the gate was held: %v", err)
	default:
	}
	// The holder (another process) unlocks, seeding the shared session.
	other := newNativeStoreAt(dir, s.runtimeDir)
	if err := other.unlockIdentity("test-pass", unlockExpiryAt(time.Now())); err != nil {
		t.Fatal(err)
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("waiter Get = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter never proceeded after the gate was released")
	}
	if n := prompts.Load(); n != 0 {
		t.Fatalf("waiter prompted %d times, want 0", n)
	}
}

// A caller that cannot prompt (no TTY) never waits on the gate: it gets the
// locked error immediately even while another prompt is open.
func TestEnsureIdentityNoTTYDoesNotWaitOnGate(t *testing.T) {
	setupAgentEnv(t)
	askPolicy(t, false)
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	s.clearNativeSession()
	var prompts atomic.Int32
	s.prompt = func(string) (string, error) { prompts.Add(1); return "test-pass", nil }
	stdinIsTTY = func() bool { return false } // restored by nativeTestStore's cleanup

	release, err := acquireUnlockGate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan error, 1)
	go func() { _, err := s.Get("svc", "acct"); done <- err }()
	select {
	case err := <-done:
		if codeFromError(err) != "locked" {
			t.Fatalf("Get = %v, want locked", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("non-TTY caller blocked on the unlock gate")
	}
	if n := prompts.Load(); n != 0 {
		t.Fatalf("non-TTY caller prompted %d times", n)
	}
}

// Concurrent writers to one path (provider daemon and CLI writing the same
// runtime-dir file) must all succeed and leave no temp files behind.
func TestAtomicWriteSharedFileConcurrentWriters(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session-start")
	var wg sync.WaitGroup
	errs := make([]error, 16)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = atomicWriteSharedFile(path, []byte(strconv.Itoa(i)), 0600)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("writer %d: %v", i, err)
		}
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("stat %v perm %v", err, fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("leftover files: %d entries", len(ents))
	}
}

// stubTTYRead replaces the raw terminal read and state save/restore, and
// shortens the TTY prompt bound. It returns a counter of restores.
func stubTTYRead(t *testing.T, read func(int) ([]byte, error), timeout time.Duration) *atomic.Int32 {
	t.Helper()
	var restores atomic.Int32
	oldRead, oldSave, oldTimeout := ttyReadPassword, ttySaveState, ttyPromptTimeout
	ttyReadPassword = read
	ttySaveState = func(int) (func(), error) { return func() { restores.Add(1) }, nil }
	ttyPromptTimeout = timeout
	t.Cleanup(func() { ttyReadPassword, ttySaveState, ttyPromptTimeout = oldRead, oldSave, oldTimeout })
	return &restores
}

// An unanswered TTY prompt gives up with unlock_timeout and restores the
// terminal instead of holding the caller forever.
func TestPassphrasePromptTTYTimesOut(t *testing.T) {
	oldTTY := stdinIsTTY
	stdinIsTTY = func() bool { return true }
	t.Cleanup(func() { stdinIsTTY = oldTTY })
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	restores := stubTTYRead(t, func(int) ([]byte, error) { <-block; return nil, io.EOF }, 30*time.Millisecond)
	start := time.Now()
	_, err := nativePassphrasePromptTTY("OmaSeal passphrase")
	if codeFromError(err) != "unlock_timeout" {
		t.Fatalf("err = %v, want unlock_timeout", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("prompt took %v, want about the bound", time.Since(start))
	}
	if n := restores.Load(); n != 1 {
		t.Fatalf("terminal restored %d times, want 1", n)
	}
}

// An answered prompt returns the passphrase; a read error (EOF) returns at once.
func TestPassphrasePromptTTYAnswerAndEOF(t *testing.T) {
	oldTTY := stdinIsTTY
	stdinIsTTY = func() bool { return true }
	t.Cleanup(func() { stdinIsTTY = oldTTY })
	stubTTYRead(t, func(int) ([]byte, error) { return []byte("pw"), nil }, time.Minute)
	if pass, err := nativePassphrasePromptTTY("x"); err != nil || pass != "pw" {
		t.Fatalf("got %q, %v", pass, err)
	}
	stubTTYRead(t, func(int) ([]byte, error) { return nil, io.EOF }, time.Minute)
	if _, err := nativePassphrasePromptTTY("x"); !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v, want EOF", err)
	}
}

// A terminal left at the passphrase prompt releases the unlock gate when the
// prompt times out, and the reader is told why.
func TestEnsureIdentityAbandonedPromptReleasesGate(t *testing.T) {
	setupAgentEnv(t)
	askPolicy(t, false)
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	s.clearNativeSession()
	stdinIsTTY = func() bool { return true } // restored by nativeTestStore's cleanup
	s.prompt = nativePassphrasePromptTTY
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	stubTTYRead(t, func(int) ([]byte, error) { <-block; return nil, io.EOF }, 30*time.Millisecond)

	_, err := s.Get("svc", "acct")
	if codeFromError(err) != "unlock_timeout" {
		t.Fatalf("Get = %v, want unlock_timeout", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	release, err := acquireUnlockGate(ctx, nil)
	if err != nil {
		t.Fatalf("gate still held after the prompt was abandoned: %v", err)
	}
	release()
}

// A TTY prompt that times out after the store was unlocked out of band (the
// panel) returns the live session instead of unlock_timeout.
func TestEnsureIdentityPromptTimeoutAfterOutOfBandUnlock(t *testing.T) {
	setupAgentEnv(t)
	askPolicy(t, false)
	s, dir := nativeTestStore(t)
	initNative(t, s, "test-pass")
	s.clearNativeSession()
	stdinIsTTY = func() bool { return true } // restored by nativeTestStore's cleanup
	s.prompt = func(string) (string, error) {
		other := newNativeStoreAt(dir, s.runtimeDir)
		if err := other.unlockIdentity("test-pass", unlockExpiryAt(time.Now())); err != nil {
			t.Fatal(err)
		}
		return "", newError("unlock_timeout", "x", errors.New("timed out"))
	}
	if _, err := s.Get("svc", "acct"); codeFromError(err) == "unlock_timeout" || codeFromError(err) == "locked" {
		t.Fatalf("Get = %v, want the out-of-band session used", err)
	}
}

// A first-init prompt (or its confirmation) that times out reports
// unlock_timeout, not "passphrase required" or a mismatch.
func TestInitPromptTimeoutKeepsCode(t *testing.T) {
	timeout := newError("unlock_timeout", "x", errors.New("timed out"))
	for _, failAt := range []int{1, 2} {
		s, _ := nativeTestStore(t)
		calls := 0
		s.prompt = func(string) (string, error) {
			calls++
			if calls == failAt {
				return "", timeout
			}
			return "new-pass", nil
		}
		if err := s.Set("svc", "acct", "v"); codeFromError(err) != "unlock_timeout" {
			t.Fatalf("prompt %d timed out: Set = %v (code %s), want unlock_timeout", failAt, err, codeFromError(err))
		}
	}
}
