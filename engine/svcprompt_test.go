package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const promptTestPass = "right-pass"

// fakePrompt stands in for svcUnlockPrompt: counts calls, records the
// description and prompt ctx, and blocks until released.
type fakePrompt struct {
	calls   atomic.Int32
	pass    string
	release chan struct{} // nil = answer immediately
	started chan struct{} // receives one token per call
	mu      sync.Mutex
	desc    string
	ctx     context.Context
}

func (f *fakePrompt) fn(ctx context.Context, desc string) (string, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.desc, f.ctx = desc, ctx
	f.mu.Unlock()
	select {
	case f.started <- struct{}{}:
	default:
	}
	if f.release != nil {
		<-f.release // deliberately ignores ctx: models an unwrap that finishes late
	}
	return f.pass, nil
}

func (f *fakePrompt) promptCtx() context.Context {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ctx
}

// promptEnv builds a daemon whose store is initialised (passphrase
// promptTestPass), locked, and shares the agent runtime dir as in production.
func promptEnv(t *testing.T, mode string, fp *fakePrompt) (*svcDaemon, *time.Time) {
	t.Helper()
	bus := newSvcTestBus(t)
	d, now := newRevokeDaemon(t, bus)
	*now = now.Truncate(time.Second)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	oldTTY := stdinIsTTY
	stdinIsTTY = func() bool { return true }
	t.Cleanup(func() { stdinIsTTY = oldTTY })
	oldNow := agentNow
	agentNow = d.now
	t.Cleanup(func() { agentNow = oldNow })
	oldPoll := unlockGatePoll
	unlockGatePoll = 5 * time.Millisecond
	t.Cleanup(func() { unlockGatePoll = oldPoll })

	s := newNativeStoreAt(promptStoreDir(t), agentRuntimeDir())
	s.now = d.now
	d.store = s
	if err := saveAgentPolicy(AgentPolicy{Mode: mode, SessionMinutes: 15}); err != nil {
		t.Fatal(err)
	}

	if fp.started == nil {
		fp.started = make(chan struct{}, 16)
	}
	if fp.pass == "" {
		fp.pass = promptTestPass
	}
	old := svcUnlockPrompt
	svcUnlockPrompt = fp.fn
	t.Cleanup(func() { svcUnlockPrompt = old })
	return d, now
}

var (
	promptTplOnce  sync.Once
	promptTplFiles map[string][]byte
)

// promptStoreDir returns a fresh store dir holding an initialised store
// (passphrase promptTestPass, item svc/acct = "seed"). The scrypt-wrapped
// identity is built once per test binary and copied: scrypt is seconds per
// call under -race.
func promptStoreDir(t *testing.T) string {
	t.Helper()
	promptTplOnce.Do(func() {
		src := newNativeStoreAt(t.TempDir(), t.TempDir())
		initNative(t, src, promptTestPass)
		ents, err := os.ReadDir(src.dir)
		if err != nil {
			t.Fatal(err)
		}
		promptTplFiles = map[string][]byte{}
		for _, e := range ents {
			if e.IsDir() {
				t.Fatalf("unexpected subdir %s in store dir", e.Name())
			}
			b, err := os.ReadFile(filepath.Join(src.dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			promptTplFiles[e.Name()] = b
		}
	})
	dir := t.TempDir()
	for n, b := range promptTplFiles {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func waitFlightRefs(t *testing.T, d *svcDaemon, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		d.mu.Lock()
		f := d.flight
		ok := f != nil && f.refs == n
		d.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("flight never reached %d joined callers", n)
}

func waitStarted(t *testing.T, fp *fakePrompt) {
	t.Helper()
	select {
	case <-fp.started:
	case <-time.After(5 * time.Second):
		t.Fatal("prompt never opened")
	}
}

func runUnlockCalls(d *svcDaemon, n int) chan error {
	out := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() { out <- d.unlockViaPrompt(context.Background(), "test-exe") }()
	}
	return out
}

func collect(t *testing.T, ch chan error, n int) []error {
	t.Helper()
	var errs []error
	for i := 0; i < n; i++ {
		select {
		case e := <-ch:
			errs = append(errs, e)
		case <-time.After(10 * time.Second):
			t.Fatal("caller never returned")
		}
	}
	return errs
}

func sessionFilePresent(d *svcDaemon) bool {
	_, err := os.Stat(filepath.Join(d.store.runtimeDir, nativeSessJSONFile))
	return err == nil
}

func TestSvcPromptCoalescesFiveCallers(t *testing.T) {
	fp := &fakePrompt{release: make(chan struct{})}
	d, now := promptEnv(t, "ask", fp)

	ch := runUnlockCalls(d, 5)
	waitStarted(t, fp)
	waitFlightRefs(t, d, 5)
	close(fp.release)
	for _, e := range collect(t, ch, 5) {
		if e != nil {
			t.Fatalf("caller error: %v", e)
		}
	}
	if n := fp.calls.Load(); n != 1 {
		t.Fatalf("prompt opened %d times, want 1", n)
	}
	want := unlockExpiryAt(*now)
	assertOneWindow(t, d.store, want)
	if d.locked() {
		t.Fatal("daemon locked after a successful unlock")
	}
	fp.mu.Lock()
	desc := fp.desc
	fp.mu.Unlock()
	for _, w := range []string{"apps", "CLI", "agents", "requested by test-exe"} {
		if !strings.Contains(desc, w) {
			t.Fatalf("dialog text %q misses %q", desc, w)
		}
	}
}

func TestSvcPromptOpenModeWritesNoAgentSession(t *testing.T) {
	fp := &fakePrompt{}
	d, now := promptEnv(t, "open", fp)

	if err := d.unlockViaPrompt(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if got := nativeSessionExpiry(t, d.store.runtimeDir); got != unlockExpiryAt(*now).Unix() {
		t.Fatalf("native expiry %d", got)
	}
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("open mode wrote an agent session")
	}
}

func TestSvcPromptWrongPassphraseSharedFailure(t *testing.T) {
	fp := &fakePrompt{release: make(chan struct{}), pass: "wrong"}
	d, _ := promptEnv(t, "ask", fp)

	ch := runUnlockCalls(d, 4)
	waitStarted(t, fp)
	waitFlightRefs(t, d, 4)
	close(fp.release)
	for _, e := range collect(t, ch, 4) {
		if e == nil || codeFromError(e) != "unlock_denied" {
			t.Fatalf("want unlock_denied, got %v", e)
		}
	}
	if sessionFilePresent(d) {
		t.Fatal("failed unlock left a native session")
	}
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("failed unlock left an agent session")
	}
	// AE4: a request after the failure opens a fresh prompt.
	fp.pass = promptTestPass
	if err := d.unlockViaPrompt(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if n := fp.calls.Load(); n != 2 {
		t.Fatalf("prompt calls %d, want 2", n)
	}
}

func TestSvcPromptOneCallerCancelsOthersSucceed(t *testing.T) {
	fp := &fakePrompt{release: make(chan struct{})}
	d, _ := promptEnv(t, "ask", fp)

	cctx, cancel := context.WithCancel(context.Background())
	cancelled := make(chan error, 1)
	go func() { cancelled <- d.unlockViaPrompt(cctx, "a") }()
	waitStarted(t, fp)
	ch := runUnlockCalls(d, 2)
	waitFlightRefs(t, d, 3)

	cancel()
	if err := <-cancelled; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller got %v", err)
	}
	waitFlightRefs(t, d, 2)
	if fp.promptCtx().Err() != nil {
		t.Fatal("one caller leaving cancelled the shared prompt")
	}
	close(fp.release)
	for _, e := range collect(t, ch, 2) {
		if e != nil {
			t.Fatalf("remaining caller error: %v", e)
		}
	}
	if fp.calls.Load() != 1 || !sessionFilePresent(d) {
		t.Fatal("expected one prompt and a seeded session")
	}
}

func TestSvcPromptAllCallersGoneCancelsFlight(t *testing.T) {
	fp := &fakePrompt{release: make(chan struct{})}
	d, _ := promptEnv(t, "ask", fp)

	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.unlockViaPrompt(cctx, "a") }()
	waitStarted(t, fp)
	cancel()
	<-done
	select {
	case <-fp.promptCtx().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("prompt ctx not cancelled after the last caller left")
	}
	close(fp.release)
	// A new caller must not join the dead flight: it prompts fresh and commits.
	if err := d.unlockViaPrompt(context.Background(), "b"); err != nil {
		t.Fatal(err)
	}
	if !sessionFilePresent(d) {
		t.Fatal("fresh flight did not seed a session")
	}
}

// lockEventVetoes drives a lock event while the prompt is open and checks the
// veto, then that a later call prompts again and succeeds.
func lockEventVetoes(t *testing.T, lock func(d *svcDaemon)) {
	t.Helper()
	fp := &fakePrompt{release: make(chan struct{})}
	d, _ := promptEnv(t, "ask", fp)

	ch := runUnlockCalls(d, 1)
	waitStarted(t, fp)
	lock(d)
	select {
	case <-fp.promptCtx().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("lock event did not close the dialog")
	}
	fp.release <- struct{}{} // the passphrase was already entered
	if e := collect(t, ch, 1)[0]; e == nil {
		t.Fatal("vetoed unlock returned success")
	}
	if sessionFilePresent(d) {
		t.Fatal("vetoed unlock wrote a native session")
	}
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("vetoed unlock wrote an agent session")
	}
	if !d.locked() {
		t.Fatal("daemon unlocked despite the lock event")
	}

	close(fp.release)
	if err := d.unlockViaPrompt(context.Background(), "x"); err != nil {
		t.Fatalf("later call: %v", err)
	}
	if fp.calls.Load() != 2 || d.locked() {
		t.Fatalf("later call did not prompt and unlock (calls=%d)", fp.calls.Load())
	}
}

func TestSvcPromptLockDaemonVetoesCommit(t *testing.T) {
	lockEventVetoes(t, func(d *svcDaemon) { d.lockDaemon() })
}

func TestSvcPromptSuspendNoIdentityVetoesCommit(t *testing.T) {
	lockEventVetoes(t, func(d *svcDaemon) { d.relockForSuspend("suspend") })
}

func TestSvcPromptGateHeldElsewhereSeedsSession(t *testing.T) {
	fp := &fakePrompt{}
	d, now := promptEnv(t, "ask", fp)

	contention := waitForGateContention(t)
	release, err := acquireUnlockGate(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	done := runUnlockCalls(d, 1)
	awaitContention(t, contention) // flight is parked on the gate
	if fp.calls.Load() != 0 {
		t.Fatal("prompted while another unlock held the gate")
	}
	// The other process finishes its unlock: seeds the shared session.
	other := newNativeStoreAt(d.store.dir, d.store.runtimeDir)
	other.now = d.now
	if err := other.unlockIdentity(promptTestPass, unlockExpiryAt(*now)); err != nil {
		t.Fatal(err)
	}
	release()
	if e := collect(t, done, 1)[0]; e != nil {
		t.Fatalf("provider op after other unlock: %v", e)
	}
	if fp.calls.Load() != 0 {
		t.Fatal("provider prompted after the other unlock succeeded")
	}
	if d.locked() {
		t.Fatal("daemon did not adopt the session")
	}
}

func TestSvcPromptUnlockSharedWithCLIStore(t *testing.T) {
	fp := &fakePrompt{}
	d, _ := promptEnv(t, "ask", fp)
	if err := d.unlockViaPrompt(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	// AE2: a second store on the same dirs (the CLI) reads with no prompt.
	cli := newNativeStoreAt(d.store.dir, d.store.runtimeDir)
	cli.now = d.now
	cli.prompt = func(string) (string, error) {
		t.Fatal("CLI prompted after provider unlock")
		return "", nil
	}
	got, err := cli.Get("svc", "acct")
	if err != nil || got != "seed" {
		t.Fatalf("CLI read = %q, %v", got, err)
	}
}

func TestSvcPromptAgentLockRelocksDaemon(t *testing.T) {
	fp := &fakePrompt{}
	d, _ := promptEnv(t, "ask", fp)
	if err := d.unlockViaPrompt(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if d.locked() {
		t.Fatal("not unlocked")
	}
	if err := clearAgentSession(); err != nil { // `omaseal agent lock`
		t.Fatal(err)
	}
	if !d.locked() {
		t.Fatal("daemon still unlocked after agent lock")
	}
}

func TestSvcPromptTTLExpiryLocks(t *testing.T) {
	fp := &fakePrompt{}
	d, now := promptEnv(t, "ask", fp)
	if err := d.unlockViaPrompt(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Hour)
	if !d.locked() {
		t.Fatal("daemon unlocked past the session expiry")
	}
}

func TestSvcPromptSuspendAndLockWipeEverything(t *testing.T) {
	for name, lock := range map[string]func(*svcDaemon){
		"suspend": func(d *svcDaemon) { d.relockForSuspend("suspend") },
		"lock":    func(d *svcDaemon) { d.lockDaemon() },
	} {
		t.Run(name, func(t *testing.T) {
			fp := &fakePrompt{}
			d, _ := promptEnv(t, "ask", fp)
			if err := d.unlockViaPrompt(context.Background(), "x"); err != nil {
				t.Fatal(err)
			}
			// Stale v0.7.1 marker left by an upgrade.
			if err := writeFileMode(svcUnlockEpochPath(), []byte("1"), 0600); err != nil {
				t.Fatal(err)
			}
			lock(d)
			if sessionFilePresent(d) {
				t.Fatal("native session survived")
			}
			if _, ok := readSessionExpiry(); ok {
				t.Fatal("agent session survived")
			}
			if name == "lock" {
				if _, err := os.Stat(svcUnlockEpochPath()); !os.IsNotExist(err) {
					t.Fatal("stale unlock-epoch marker not removed")
				}
			}
			if !d.locked() {
				t.Fatal("daemon unlocked after lock event")
			}
		})
	}
}

func TestSvcPromptWritesNoUnlockEpochMarker(t *testing.T) {
	fp := &fakePrompt{}
	d, _ := promptEnv(t, "ask", fp)
	if err := d.unlockViaPrompt(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(svcUnlockEpochPath()); !os.IsNotExist(err) {
		t.Fatal("unlock-epoch marker written")
	}
}

// A terminal sitting at the passphrase prompt (holding the gate) and a
// provider request behind it: the provider logs that it is waiting, gives up
// with unlock_pending after the bounded wait, and never opens its dialog.
// Once the terminal lets go, the next request prompts normally.
func TestSvcPromptStuckCLIPromptTimesOutProvider(t *testing.T) {
	fp := &fakePrompt{}
	d, _ := promptEnv(t, "ask", fp)
	logs := captureLog(t)
	shortGateWait(t, 50*time.Millisecond)

	release, err := acquireUnlockGate(context.Background(), nil) // the stuck terminal
	if err != nil {
		t.Fatal(err)
	}
	e := collect(t, runUnlockCalls(d, 1), 1)[0]
	if codeFromError(e) != "unlock_pending" {
		t.Fatalf("provider unlock = %v, want unlock_pending", e)
	}
	if fp.calls.Load() != 0 {
		t.Fatal("provider prompted while another prompt held the gate")
	}
	if !strings.Contains(logs.String(), "waiting for another unlock prompt") {
		t.Fatalf("no waiting notice in log: %q", logs.String())
	}
	release()
	if e := collect(t, runUnlockCalls(d, 1), 1)[0]; e != nil {
		t.Fatalf("unlock after release: %v", e)
	}
	if fp.calls.Load() != 1 || d.locked() {
		t.Fatalf("after release: calls=%d locked=%v, want 1 and unlocked", fp.calls.Load(), d.locked())
	}
}
