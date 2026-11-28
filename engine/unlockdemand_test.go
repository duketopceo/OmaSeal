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

// offsetClock is real time plus a movable offset, so tests can jump minutes
// ahead while polling loops keep running on real timers.
type offsetClock struct{ off atomic.Int64 }

func (c *offsetClock) Now() time.Time { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *offsetClock) Add(d time.Duration) {
	c.off.Add(int64(d))
}

// udWorld is the display-free fixture: one shared fake "store" (live flag),
// a runtime dir, and constructors for coordinator instances that behave like
// separate omaseal mcp processes.
type udWorld struct {
	t       *testing.T
	clk     *offsetClock
	live    atomic.Bool
	prompts atomic.Int32
	notifs  atomic.Int32
	// promptFn answers the fake prompt; default returns "right" at once.
	promptFn func(ctx context.Context, title, label, desc string) (string, error)
	notifyFn func(title, body string) error
	probeFn  func() bool
	probes   atomic.Int32
	mu       sync.Mutex
	titles   []string
	labels   []string
	descs    []string
	nTitles  []string
	nBodies  []string
}

func newUDWorld(t *testing.T) *udWorld {
	t.Helper()
	setupAgentEnv(t)
	t.Setenv("WAYLAND_DISPLAY", "wayland-1")
	t.Setenv("DISPLAY", "")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	w := &udWorld{t: t, clk: &offsetClock{}}
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) { return "right", nil }
	w.probeFn = func() bool { return false }
	return w
}

func (w *udWorld) coordinator(pid int) *unlockCoordinator {
	c := newUnlockCoordinator()
	c.dir = agentRuntimeDir()
	c.now = w.clk.Now
	c.poll = 5 * time.Millisecond
	c.pid = pid
	c.pidAlive = func(int) bool { return true }
	c.supported = func() bool { return true }
	c.live = func() bool { return w.live.Load() }
	c.unlock = func(pass string) error {
		if pass != "right" {
			return errors.New("wrong passphrase")
		}
		w.live.Store(true)
		return nil
	}
	c.observed = func() string { return "claude" }
	c.lockProbe = func() bool { w.probes.Add(1); return w.probeFn() }
	c.prompt = func(ctx context.Context, title, label, desc string) (string, error) {
		w.prompts.Add(1)
		w.mu.Lock()
		w.titles = append(w.titles, title)
		w.labels = append(w.labels, label)
		w.descs = append(w.descs, desc)
		w.mu.Unlock()
		return w.promptFn(ctx, title, label, desc)
	}
	c.notify = func(title, body string) error {
		w.notifs.Add(1)
		w.mu.Lock()
		w.nTitles = append(w.nTitles, title)
		w.nBodies = append(w.nBodies, body)
		w.mu.Unlock()
		if w.notifyFn != nil {
			return w.notifyFn(title, body)
		}
		return nil
	}
	return c
}

var udReq = unlockRequest{Agent: "claude-code", Tool: "omaseal_get", Service: "openrouter", Account: "default"}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	dl := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(dl) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

type udResult struct {
	code string
	rem  time.Duration
	err  error
}

func (c *unlockCoordinator) async(ctx context.Context, req unlockRequest, wait time.Duration) chan udResult {
	ch := make(chan udResult, 1)
	go func() {
		code, rem, err := c.request(ctx, req, wait)
		ch <- udResult{code, rem, err}
	}()
	return ch
}

func recv(t *testing.T, ch chan udResult) udResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("request did not return")
		return udResult{}
	}
}

// AE1: a correct passphrase unlocks the native store and the agent session
// through the real unlock path with one shared expiry.
func TestUnlockCoordinatorAE1CorrectPassphraseSharesExpiry(t *testing.T) {
	_, s := windowEnv(t, false)
	var prompts atomic.Int32
	c := newUnlockCoordinator()
	c.poll = 5 * time.Millisecond
	c.notify = func(string, string) error { return nil }
	c.prompt = func(ctx context.Context, title, label, desc string) (string, error) {
		prompts.Add(1)
		return "win-pass", nil
	}
	t.Setenv("WAYLAND_DISPLAY", "wayland-1")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	code, _, err := c.request(context.Background(), udReq, 5*time.Second)
	if err != nil || code != "ok" {
		t.Fatalf("code=%q err=%v, want ok", code, err)
	}
	if !s.sessionLive() {
		t.Fatal("native session not live after unlock")
	}
	agentExp, ok := readSessionExpiry()
	if !ok {
		t.Fatal("agent session missing")
	}
	if got := nativeSessionExpiry(t, agentRuntimeDir()); got != agentExp.Unix() {
		t.Fatalf("native expiry %d != agent expiry %d", got, agentExp.Unix())
	}
	if prompts.Load() != 1 {
		t.Fatalf("prompts=%d", prompts.Load())
	}
}

// AE2: two coordinator instances sharing a runtime dir produce one prompt.
func TestUnlockCoordinatorAE2OnePromptForTwoRequests(t *testing.T) {
	w := newUDWorld(t)
	release := make(chan struct{})
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		<-release
		return "right", nil
	}
	a, b := w.coordinator(os.Getpid()), w.coordinator(os.Getpid())
	ra := a.async(context.Background(), udReq, 10*time.Second)
	waitFor(t, "first prompt", func() bool { return w.prompts.Load() == 1 })
	other := udReq
	other.Agent, other.Service, other.Account = "codex", "github", "token"
	rb := b.async(context.Background(), other, 10*time.Second)
	time.Sleep(60 * time.Millisecond) // give b time to (wrongly) start its own prompt
	close(release)
	if r := recv(t, ra); r.code != "ok" {
		t.Fatalf("a: %+v", r)
	}
	if r := recv(t, rb); r.code != "ok" {
		t.Fatalf("b: %+v", r)
	}
	if n := w.prompts.Load(); n != 1 {
		t.Fatalf("prompt called %d times, want exactly 1", n)
	}
}

// holdLockAsOtherProcess simulates a live holder in another process: the
// flock is held and a pending state names its pid and deadline.
func holdLockAsOtherProcess(t *testing.T, c *unlockCoordinator, pid int, deadline time.Time) (release func()) {
	t.Helper()
	f, ok, err := tryLockFile(c.lockPath())
	if err != nil || !ok {
		t.Fatalf("hold lock: ok=%v err=%v", ok, err)
	}
	if err := c.writeState(unlockState{Pending: true, PID: pid, Req: "other", DeadlineMS: deadline.UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	return func() { unlockFile(f) }
}

func TestUnlockCoordinatorJoinsOtherProcessAndReturnsOKWithoutPrompting(t *testing.T) {
	w := newUDWorld(t)
	holder := w.coordinator(4242)
	release := holdLockAsOtherProcess(t, holder, 4242, w.clk.Now().Add(time.Minute))
	b := w.coordinator(os.Getpid())
	rb := b.async(context.Background(), udReq, 10*time.Second)
	time.Sleep(60 * time.Millisecond)
	w.live.Store(true) // the other process unlocks
	_ = holder.writeState(unlockState{})
	release()
	if r := recv(t, rb); r.code != "ok" {
		t.Fatalf("got %+v, want ok", r)
	}
	if n := w.prompts.Load(); n != 0 {
		t.Fatalf("joined waiter prompted %d times", n)
	}
}

// AE4: a decline starts a 5-minute cooldown that every later request sees.
func TestUnlockCoordinatorAE4DeclineCooldown(t *testing.T) {
	w := newUDWorld(t)
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		return "", errPromptCancelled
	}
	c := w.coordinator(os.Getpid())
	code, rem, err := c.request(context.Background(), udReq, 5*time.Second)
	if err != nil || code != "unlock_declined" {
		t.Fatalf("first: code=%q err=%v", code, err)
	}
	if rem < 295*time.Second || rem > 300*time.Second {
		t.Fatalf("first remaining %v, want about 300s", rem)
	}
	w.clk.Add(2 * time.Minute)
	other := w.coordinator(os.Getpid() + 1)
	code, rem, err = other.request(context.Background(), udReq, 5*time.Second)
	if err != nil || code != "unlock_declined" {
		t.Fatalf("second: code=%q err=%v", code, err)
	}
	if rem < 175*time.Second || rem > 182*time.Second {
		t.Fatalf("second remaining %v, want about 180s", rem)
	}
	if n := w.prompts.Load(); n != 1 {
		t.Fatalf("prompts=%d, want 1 (none during cooldown)", n)
	}
	w.clk.Add(4 * time.Minute) // cooldown over: prompts again
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) { return "right", nil }
	if code, _, _ = other.request(context.Background(), udReq, 5*time.Second); code != "ok" {
		t.Fatalf("after cooldown: %q", code)
	}
}

func TestUnlockCoordinatorTimeoutCooldown60s(t *testing.T) {
	w := newUDWorld(t)
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		<-ctx.Done()
		return "", errPromptCancelled // guiPromptDesc returns the same error for cancel and timeout
	}
	c := w.coordinator(os.Getpid())
	c.window = 80 * time.Millisecond
	code, rem, err := c.request(context.Background(), udReq, 5*time.Second)
	if err != nil || code != "unlock_timeout" {
		t.Fatalf("code=%q err=%v, want unlock_timeout", code, err)
	}
	if rem < 55*time.Second || rem > 60*time.Second {
		t.Fatalf("remaining %v, want about 60s", rem)
	}
	w.clk.Add(20 * time.Second)
	code, rem, _ = w.coordinator(os.Getpid()).request(context.Background(), udReq, 5*time.Second)
	if code != "unlock_timeout" || rem < 37*time.Second || rem > 42*time.Second {
		t.Fatalf("code=%q rem=%v, want unlock_timeout about 40s", code, rem)
	}
	if n := w.prompts.Load(); n != 1 {
		t.Fatalf("prompts=%d, want 1", n)
	}
}

func TestUnlockCoordinatorThreeWrongPassphrasesCountAsDecline(t *testing.T) {
	w := newUDWorld(t)
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) { return "wrong", nil }
	c := w.coordinator(os.Getpid())
	code, rem, _ := c.request(context.Background(), udReq, 5*time.Second)
	if code != "unlock_declined" || rem < 295*time.Second {
		t.Fatalf("code=%q rem=%v, want unlock_declined about 300s", code, rem)
	}
	if n := w.prompts.Load(); n != 3 {
		t.Fatalf("prompts=%d, want 3 tries in one prompt", n)
	}
	if w.live.Load() {
		t.Fatal("wrong passphrase unlocked the store")
	}
}

func TestUnlockCoordinatorWrongThenRightStillUnlocks(t *testing.T) {
	w := newUDWorld(t)
	var n atomic.Int32
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		if n.Add(1) == 1 {
			return "wrong", nil
		}
		return "right", nil
	}
	code, _, _ := w.coordinator(os.Getpid()).request(context.Background(), udReq, 5*time.Second)
	if code != "ok" {
		t.Fatalf("code=%q", code)
	}
}

// AE5: SSH wins over a stray display.
func TestUnlockCoordinatorAE5SSHUnavailable(t *testing.T) {
	for _, env := range []string{"SSH_CONNECTION", "SSH_TTY"} {
		t.Run(env, func(t *testing.T) {
			w := newUDWorld(t)
			t.Setenv(env, "10.0.0.1 22 10.0.0.2 5000")
			t.Setenv("DISPLAY", ":0")
			start := time.Now()
			code, _, err := w.coordinator(os.Getpid()).request(context.Background(), udReq, 5*time.Second)
			if err != nil || code != "unlock_unavailable" {
				t.Fatalf("code=%q err=%v", code, err)
			}
			if time.Since(start) > time.Second || w.prompts.Load() != 0 || w.notifs.Load() != 0 {
				t.Fatalf("not immediate or prompted: %v prompts=%d", time.Since(start), w.prompts.Load())
			}
		})
	}
}

func TestUnlockCoordinatorNoGraphicalSessionUnavailable(t *testing.T) {
	w := newUDWorld(t)
	t.Setenv("WAYLAND_DISPLAY", "")
	code, _, _ := w.coordinator(os.Getpid()).request(context.Background(), udReq, 5*time.Second)
	if code != "unlock_unavailable" || w.prompts.Load() != 0 {
		t.Fatalf("code=%q prompts=%d", code, w.prompts.Load())
	}
}

func TestUnlockCoordinatorFreshLockedMarkerUnavailable(t *testing.T) {
	w := newUDWorld(t)
	if err := os.WriteFile(filepath.Join(agentRuntimeDir(), unlockScreenLockedMarker), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := w.coordinator(os.Getpid()).request(context.Background(), udReq, 5*time.Second)
	if code != "unlock_unavailable" || w.prompts.Load() != 0 {
		t.Fatalf("code=%q prompts=%d", code, w.prompts.Load())
	}
	if w.probes.Load() != 0 {
		t.Fatal("fresh marker must not need a probe")
	}
}

func TestUnlockCoordinatorStaleMarkerWithUnlockedProbePrompts(t *testing.T) {
	w := newUDWorld(t)
	m := filepath.Join(agentRuntimeDir(), unlockScreenLockedMarker)
	if err := os.WriteFile(m, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-30 * time.Second)
	if err := os.Chtimes(m, old, old); err != nil {
		t.Fatal(err)
	}
	code, _, _ := w.coordinator(os.Getpid()).request(context.Background(), udReq, 5*time.Second)
	if code != "ok" || w.prompts.Load() != 1 || w.probes.Load() == 0 {
		t.Fatalf("code=%q prompts=%d probes=%d", code, w.prompts.Load(), w.probes.Load())
	}
}

func TestUnlockCoordinatorStaleMarkerWithLockedProbeUnavailable(t *testing.T) {
	w := newUDWorld(t)
	w.probeFn = func() bool { return true }
	m := filepath.Join(agentRuntimeDir(), unlockScreenLockedMarker)
	_ = os.WriteFile(m, []byte("1"), 0o600)
	old := time.Now().Add(-30 * time.Second)
	_ = os.Chtimes(m, old, old)
	code, _, _ := w.coordinator(os.Getpid()).request(context.Background(), udReq, 5*time.Second)
	if code != "unlock_unavailable" || w.prompts.Load() != 0 {
		t.Fatalf("code=%q prompts=%d", code, w.prompts.Load())
	}
}

// The prompt belongs to the process, not the call: cancelling the starter
// leaves it running and a later caller gets ok.
func TestUnlockCoordinatorStarterCancelDoesNotCloseHeldPrompt(t *testing.T) {
	w := newUDWorld(t)
	release := make(chan struct{})
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		<-release
		return "right", nil
	}
	c := w.coordinator(os.Getpid())
	ctx, cancel := context.WithCancel(context.Background())
	r1 := c.async(ctx, udReq, 10*time.Second)
	waitFor(t, "prompt", func() bool { return w.prompts.Load() == 1 })
	cancel()
	if r := recv(t, r1); !errors.Is(r.err, context.Canceled) || r.code != "" {
		t.Fatalf("cancelled call: %+v", r)
	}
	r2 := w.coordinator(os.Getpid()).async(context.Background(), udReq, 10*time.Second)
	time.Sleep(30 * time.Millisecond)
	close(release)
	if r := recv(t, r2); r.code != "ok" {
		t.Fatalf("later caller: %+v", r)
	}
	if n := w.prompts.Load(); n != 1 {
		t.Fatalf("prompts=%d, want 1", n)
	}
}

func TestUnlockCoordinatorWaitLimitReturnsPendingWhilePromptRuns(t *testing.T) {
	w := newUDWorld(t)
	release := make(chan struct{})
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		<-release
		return "right", nil
	}
	c := w.coordinator(os.Getpid())
	code, rem, err := c.request(context.Background(), udReq, 60*time.Millisecond)
	if err != nil || code != "unlock_pending" || rem <= 0 {
		t.Fatalf("code=%q rem=%v err=%v", code, rem, err)
	}
	close(release)
	waitFor(t, "unlock", func() bool { return w.live.Load() })
	if code, _, _ := c.request(context.Background(), udReq, time.Second); code != "ok" {
		t.Fatalf("retry: %q", code)
	}
}

func TestUnlockCoordinatorTakeoverAfterHolderDies(t *testing.T) {
	w := newUDWorld(t)
	holder := w.coordinator(4242)
	deadline := w.clk.Now().Add(90 * time.Second)
	release := holdLockAsOtherProcess(t, holder, 4242, deadline)
	b := w.coordinator(os.Getpid())
	hold := make(chan struct{})
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		<-hold
		return "right", nil
	}
	rb := b.async(context.Background(), udReq, 10*time.Second)
	time.Sleep(50 * time.Millisecond)
	if n := w.prompts.Load(); n != 0 {
		t.Fatalf("took over while holder alive: %d", n)
	}
	release() // the kernel drops a dead process's flock
	waitFor(t, "takeover prompt", func() bool { return w.prompts.Load() == 1 })
	st := b.readState()
	if !st.Pending || st.PID != os.Getpid() || st.DeadlineMS != deadline.UnixMilli() {
		t.Fatalf("takeover must keep the original deadline: %+v", st)
	}
	close(hold)
	if r := recv(t, rb); r.code != "ok" {
		t.Fatalf("got %+v", r)
	}
	if st := b.readState(); st.CooldownUntilMS != 0 {
		t.Fatalf("takeover charged a cooldown: %+v", st)
	}
}

func TestUnlockCoordinatorStalePendingPastDeadlineDoesNotBlock(t *testing.T) {
	w := newUDWorld(t)
	c := w.coordinator(os.Getpid())
	if err := c.writeState(unlockState{Pending: true, PID: 999999, Req: "dead", DeadlineMS: w.clk.Now().Add(-time.Minute).UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	c.pidAlive = func(int) bool { return false }
	code, _, _ := c.request(context.Background(), udReq, 5*time.Second)
	if code != "ok" || w.prompts.Load() != 1 {
		t.Fatalf("code=%q prompts=%d", code, w.prompts.Load())
	}
}

func TestUnlockCoordinatorNotifyFailureIsNonFatal(t *testing.T) {
	w := newUDWorld(t)
	w.notifyFn = func(string, string) error { return errors.New("no dbus") }
	code, _, err := w.coordinator(os.Getpid()).request(context.Background(), udReq, 5*time.Second)
	if err != nil || code != "ok" || w.notifs.Load() != 1 || w.prompts.Load() != 1 {
		t.Fatalf("code=%q err=%v notifs=%d prompts=%d", code, err, w.notifs.Load(), w.prompts.Load())
	}
}

func TestUnlockCoordinatorAlreadyLiveNeverPrompts(t *testing.T) {
	w := newUDWorld(t)
	w.live.Store(true)
	code, _, _ := w.coordinator(os.Getpid()).request(context.Background(), udReq, time.Second)
	if code != "ok" || w.prompts.Load() != 0 {
		t.Fatalf("code=%q prompts=%d", code, w.prompts.Load())
	}
}

func TestUnlockCoordinatorNoPrompterIsUnavailableNotDecline(t *testing.T) {
	w := newUDWorld(t)
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		return "", errNoGUIPrompter
	}
	c := w.coordinator(os.Getpid())
	code, _, _ := c.request(context.Background(), udReq, 5*time.Second)
	if code != "unlock_unavailable" {
		t.Fatalf("code=%q", code)
	}
	// A retry inside the hold does not spawn the prompter again.
	code, _, _ = c.request(context.Background(), udReq, 5*time.Second)
	if code != "unlock_unavailable" || w.prompts.Load() != 1 {
		t.Fatalf("code=%q prompts=%d", code, w.prompts.Load())
	}
}

func TestUnlockCoordinatorHostileTextIsSanitizedAndCapped(t *testing.T) {
	w := newUDWorld(t)
	c := w.coordinator(os.Getpid())
	c.observed = func() string { return "evil\n\"<b>x</b>&" + strings.Repeat("P", 500) }
	req := unlockRequest{
		Agent:   "ag\nent\"<i>&;" + strings.Repeat("Q", 500),
		Tool:    "omaseal_get\nTool: fake" + strings.Repeat("T", 500),
		Service: "svc\n\"<x>" + strings.Repeat("Z", 500),
		Account: "acct\r\nSecret: other",
	}
	if code, _, err := c.request(context.Background(), req, 5*time.Second); code != "ok" || err != nil {
		t.Fatalf("code=%q err=%v", code, err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	all := []string{w.titles[0], w.labels[0], w.descs[0], w.nTitles[0], w.nBodies[0]}
	for _, s := range all {
		if strings.ContainsAny(s, "\"<>&\r\t") {
			t.Fatalf("markup or control char survived in %q", s)
		}
	}
	for _, s := range []string{w.titles[0], w.labels[0], w.nTitles[0]} {
		if strings.Contains(s, "\n") {
			t.Fatalf("newline in single-line field %q", s)
		}
	}
	if want := "OmaSeal: unlock for " + sanitizeUnlockPart(req.Agent, 48); w.titles[0] != want || w.labels[0] != "Passphrase:" {
		t.Fatalf("title/label %q / %q", w.titles[0], w.labels[0])
	}
	if n := len(strings.TrimPrefix(w.titles[0], "OmaSeal: unlock for ")); n != 48 {
		t.Fatalf("agent in title not capped to 48: %d", n)
	}
	if n := strings.Count(w.descs[0], "Q"); n > 48 {
		t.Fatalf("agent not capped: %d", n)
	}
	if n := strings.Count(w.descs[0], "Z"); n > 96 {
		t.Fatalf("secret not capped: %d", n)
	}
	if n := strings.Count(w.descs[0], "P"); n > 48 || n == 0 {
		t.Fatalf("observed process capped wrongly: %d", n)
	}
	// Injected "Tool:" / "Secret:" text cannot add lines: the body is exactly
	// four labelled lines in order (the prompt adds one instruction paragraph).
	for _, body := range []string{w.descs[0], w.nBodies[0]} {
		lines := strings.Split(body, "\n")
		prefixes := []string{"Requested by (claimed): ", "Observed process: ", "Tool: ", "Secret: "}
		for i, p := range prefixes {
			if i >= len(lines) || !strings.HasPrefix(lines[i], p) {
				t.Fatalf("line %d lacks %q in %q", i, p, body)
			}
		}
		if body == w.nBodies[0] && len(lines) != 4 {
			t.Fatalf("notification body has %d lines", len(lines))
		}
		if strings.Count(body, "Tool:") != 1 || strings.Count(body, "Secret:") != 1 {
			t.Fatalf("injected label survived: %q", body)
		}
	}
}

func TestUnlockCoordinatorStateAndLockFiles0600(t *testing.T) {
	w := newUDWorld(t)
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		return "", errPromptCancelled
	}
	c := w.coordinator(os.Getpid())
	_, _, _ = c.request(context.Background(), udReq, 5*time.Second)
	for _, p := range []string{c.lockPath(), c.statePath()} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v, want 0600", p, st.Mode().Perm())
		}
	}
}

func TestUnlockCoordinatorStatusReportsPendingAndCooldown(t *testing.T) {
	w := newUDWorld(t)
	c := w.coordinator(os.Getpid())
	if p, r, _ := c.status(); p || r != 0 {
		t.Fatalf("idle: %v %v", p, r)
	}
	_ = c.writeState(unlockState{Pending: true, PID: 4242, DeadlineMS: w.clk.Now().Add(time.Minute).UnixMilli()})
	if p, _, _ := c.status(); !p {
		t.Fatal("pending with live pid not reported")
	}
	c.pidAlive = func(int) bool { return false }
	if p, _, _ := c.status(); p {
		t.Fatal("pending with dead pid reported")
	}
	_ = c.writeState(unlockState{CooldownUntilMS: w.clk.Now().Add(100 * time.Second).UnixMilli(), CooldownCode: "unlock_declined"})
	if _, r, code := c.status(); code != "unlock_declined" || r < 95*time.Second {
		t.Fatalf("cooldown: %v %q", r, code)
	}
}

func TestUnlockNotifyDefaultFailsFastWithoutBus(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/omaseal-test-bus")
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	done := make(chan error, 1)
	go func() { done <- defaultUnlockNotify("t", "b") }()
	select {
	case err := <-done:
		_ = err // an error on Linux, nil elsewhere; neither may hang or panic
	case <-time.After(5 * time.Second):
		t.Fatal("notify hung without a bus")
	}
}
