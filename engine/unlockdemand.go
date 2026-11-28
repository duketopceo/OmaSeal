package main

// Cross-process unlock coordinator (unlock on demand).
//
// Each agent client runs its own `omaseal mcp`, so "at most one prompt per
// store" is enforced through the runtime dir: an exclusive non-blocking flock
// on unlock-demand.lock plus a small state file. The process that wins the
// lock owns the prompt on a detached goroutine that lives until an answer or
// the absolute deadline, independent of the call that started it. Every
// caller, the winner included, then waits by polling for a live native
// session, a recorded cooldown, its own wait limit or cancellation.
//
// The passphrase is only ever typed into the prompt seam; nothing here
// accepts one from a caller.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Outcome codes returned to the MCP layer.
const (
	unlockOK          = "ok"
	unlockDeclined    = "unlock_declined"
	unlockTimeout     = "unlock_timeout"
	unlockUnavailable = "unlock_unavailable"
	unlockPending     = "unlock_pending"
)

const (
	unlockPromptWindow   = 120 * time.Second // absolute deadline of one prompt (R3)
	unlockDeclineHold    = 5 * time.Minute   // after decline or 3 wrong tries (R11)
	unlockTimeoutHold    = 60 * time.Second  // after the deadline passes (R11)
	unlockUnavailableTTL = 10 * time.Second  // no prompter installed: stops waiters spinning the prompter
	unlockPollInterval   = 250 * time.Millisecond
	unlockMarkerFresh    = 10 * time.Second // KTD7: older marker triggers a direct probe
	unlockProbeCacheFor  = 5 * time.Second
	unlockMaxTries       = 3
	unlockNotifyTitle    = "OmaSeal unlock requested"

	// unlockScreenLockedMarker is the file, in the agent runtime dir, that the
	// lock watcher rewrites on every poll while the screen is locked.
	unlockScreenLockedMarker = "screen-locked"
	unlockLockFile           = "unlock-demand.lock"
	unlockStateFile          = "unlock-demand.json"
)

// Seams. The prompt defaults to the real masked dialog (guiPromptDialog) and
// the notification to D-Bus; tests replace both.
var (
	// unlockPromptSeam asks for a masked passphrase. ctx carries the absolute
	// deadline; the dialog must close when it ends.
	unlockPromptSeam = guiPromptDialog
	// unlockNotifySeam draws attention to an open prompt. Errors are non-fatal.
	unlockNotifySeam = defaultUnlockNotify
)

// unlockRequest identifies who wants which secret. Every field is untrusted
// and is sanitized before it reaches the prompt or the notification.
type unlockRequest struct {
	Agent   string // client-reported name, shown as claimed
	Tool    string
	Service string
	Account string
}

// unlockState is the shared state file. Only the lock holder writes it.
type unlockState struct {
	Pending         bool   `json:"pending"`
	PID             int    `json:"pid,omitempty"`
	Req             string `json:"req,omitempty"`
	DeadlineMS      int64  `json:"deadline_ms,omitempty"`
	CooldownUntilMS int64  `json:"cooldown_until_ms,omitempty"`
	CooldownCode    string `json:"cooldown_code,omitempty"`
}

// Lifecycle of detached prompts: serveMCP cancels the context on stdin EOF
// and waits (bounded) for in-flight prompts, so a prompt and its GUI child
// never outlive the process that holds the flock.
var (
	unlockLifeMu     sync.Mutex
	unlockLifeCtx    context.Context
	unlockLifeCancel context.CancelFunc
	unlockPrompts    sync.WaitGroup
)

func unlockLifecycle() context.Context {
	unlockLifeMu.Lock()
	defer unlockLifeMu.Unlock()
	if unlockLifeCtx == nil || unlockLifeCtx.Err() != nil {
		unlockLifeCtx, unlockLifeCancel = context.WithCancel(context.Background())
	}
	return unlockLifeCtx
}

// unlockLifecycleShutdown cancels the lifecycle context and waits up to
// bound for running prompts to record their outcome and release the flock.
func unlockLifecycleShutdown(bound time.Duration) {
	unlockLifeMu.Lock()
	cancel := unlockLifeCancel
	unlockLifeMu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	done := make(chan struct{})
	go func() { unlockPrompts.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(bound):
	}
}

type unlockCoordinator struct {
	dir    string
	pid    int
	window time.Duration
	poll   time.Duration

	now       func() time.Time
	prompt    func(ctx context.Context, title, label, description string) (string, error)
	notify    func(title, body string) error
	unlock    func(passphrase string) error // verifies and opens store + agent session
	live      func() bool                   // native session live
	supported func() bool                   // a passphrase unlock applies to this store
	pidAlive  func(pid int) bool
	observed  func() string // observed parent process
	lockProbe func() bool   // direct screen-lock probe

	probeMu  sync.Mutex
	probeAt  time.Time
	probeVal bool
}

func newUnlockCoordinator() *unlockCoordinator {
	return &unlockCoordinator{
		dir:       agentRuntimeDir(),
		pid:       os.Getpid(),
		window:    unlockPromptWindow,
		poll:      unlockPollInterval,
		now:       func() time.Time { return agentNow() },
		prompt:    unlockPromptSeam,
		notify:    unlockNotifySeam,
		unlock:    realUnlockWithPassphrase,
		live:      unlockSessionsLive,
		supported: nativeStoreSupportsUnlock,
		pidAlive:  pidIsAlive,
		observed:  requesterName,
		lockProbe: screenLockedProbe,
	}
}

// requestUnlock is the entry point for tool handlers. It returns one outcome
// code, the seconds-granularity time remaining that goes with it (cooldown
// left for declined/timeout, prompt time left for pending), and an error only
// for cancellation (code "") or an unusable runtime dir (code unavailable).
// wait bounds this caller only; the prompt itself runs to its own deadline.
func requestUnlock(ctx context.Context, req unlockRequest, wait time.Duration) (string, time.Duration, error) {
	return newUnlockCoordinator().request(ctx, req, wait)
}

// unlockDemandStatus reports a pending prompt and any cooldown remaining for
// status output.
func unlockDemandStatus() (pending bool, cooldownRemaining time.Duration) {
	pending, cooldownRemaining, _ = newUnlockCoordinator().status()
	return pending, cooldownRemaining
}

// ceilSeconds rounds a duration up to whole seconds for agent-facing counts.
func ceilSeconds(d time.Duration) int {
	return int((d + time.Second - 1) / time.Second)
}

func (c *unlockCoordinator) lockPath() string  { return filepath.Join(c.dir, unlockLockFile) }
func (c *unlockCoordinator) statePath() string { return filepath.Join(c.dir, unlockStateFile) }

func (c *unlockCoordinator) readState() unlockState {
	var st unlockState
	raw, err := os.ReadFile(c.statePath())
	if err != nil || json.Unmarshal(raw, &st) != nil {
		return unlockState{}
	}
	return st
}

func (c *unlockCoordinator) writeState(st unlockState) error {
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return atomicWriteFile(c.statePath(), raw, 0o600)
}

func (c *unlockCoordinator) status() (bool, time.Duration, string) {
	st := c.readState()
	now := c.now()
	pending := st.Pending && st.DeadlineMS > now.UnixMilli() && c.pidAlive(st.PID)
	code, rem := cooldownOf(st, now)
	return pending, rem, code
}

func cooldownOf(st unlockState, now time.Time) (string, time.Duration) {
	if st.CooldownCode == "" || st.CooldownUntilMS <= now.UnixMilli() {
		return "", 0
	}
	return st.CooldownCode, time.Duration(st.CooldownUntilMS-now.UnixMilli()) * time.Millisecond
}

// canPrompt implements KTD7. It is only consulted before a caller joins or
// starts a prompt, never to cancel a prompt that is already open.
func (c *unlockCoordinator) canPrompt() bool {
	if !c.supported() {
		return false
	}
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return false // SSH wins over a stray DISPLAY
	}
	if !graphicalSession() {
		return false
	}
	st, err := os.Stat(filepath.Join(c.dir, unlockScreenLockedMarker))
	if err != nil {
		return true // absent marker means unlocked
	}
	if c.now().Sub(st.ModTime()) < unlockMarkerFresh {
		return false
	}
	return !c.probeLocked() // stale marker: ask the system, a dead watcher must not block
}

func (c *unlockCoordinator) probeLocked() bool {
	c.probeMu.Lock()
	defer c.probeMu.Unlock()
	if !c.probeAt.IsZero() && time.Since(c.probeAt) < unlockProbeCacheFor {
		return c.probeVal
	}
	c.probeVal = c.lockProbe()
	c.probeAt = time.Now()
	return c.probeVal
}

func (c *unlockCoordinator) request(ctx context.Context, req unlockRequest, wait time.Duration) (string, time.Duration, error) {
	if wait <= 0 {
		wait = c.window
	}
	limit := c.now().Add(wait)
	for {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		if c.live() {
			return unlockOK, 0, nil
		}
		if !c.canPrompt() {
			return unlockUnavailable, 0, nil
		}
		st := c.readState()
		now := c.now()
		if code, rem := cooldownOf(st, now); code != "" {
			return code, rem, nil
		}
		f, got, err := tryLockFile(c.lockPath())
		if err != nil {
			return unlockUnavailable, 0, err
		}
		if got {
			// Re-decide under the lock: another process may have just finished.
			if c.live() {
				unlockFile(f)
				return unlockOK, 0, nil
			}
			st = c.readState()
			now = c.now()
			if code, rem := cooldownOf(st, now); code != "" {
				unlockFile(f)
				return code, rem, nil
			}
			// Takeover keeps the original absolute deadline; otherwise start fresh.
			deadline := now.Add(c.window).UnixMilli()
			if st.Pending && st.DeadlineMS > now.UnixMilli() {
				deadline = st.DeadlineMS
			}
			next := unlockState{Pending: true, PID: c.pid, Req: newUnlockReqID(), DeadlineMS: deadline}
			if err := c.writeState(next); err != nil {
				unlockFile(f)
				return unlockUnavailable, 0, err
			}
			unlockPrompts.Add(1)
			go func() {
				defer unlockPrompts.Done()
				c.runPrompt(f, req, deadline) // owns f until the prompt ends
			}()
		}
		if !c.now().Before(limit) {
			var rem time.Duration
			if st := c.readState(); st.Pending {
				rem = time.Duration(st.DeadlineMS-c.now().UnixMilli()) * time.Millisecond
			}
			if rem < 0 {
				rem = 0
			}
			return unlockPending, rem, nil
		}
		select {
		case <-ctx.Done():
			return "", 0, ctx.Err()
		case <-time.After(c.poll):
		}
	}
}

// runPrompt is the detached prompt loop. It holds the flock until it has
// recorded its outcome, so a waiter never sees a free lock with a stale
// pending state unless this process died.
func (c *unlockCoordinator) runPrompt(f *os.File, req unlockRequest, deadlineMS int64) {
	defer unlockFile(f)
	outcome := c.promptLoop(req, deadlineMS)
	now := c.now()
	st := unlockState{}
	switch outcome {
	case unlockDeclined:
		st.CooldownUntilMS, st.CooldownCode = now.Add(unlockDeclineHold).UnixMilli(), unlockDeclined
	case unlockTimeout:
		st.CooldownUntilMS, st.CooldownCode = now.Add(unlockTimeoutHold).UnixMilli(), unlockTimeout
	case unlockUnavailable:
		st.CooldownUntilMS, st.CooldownCode = now.Add(unlockUnavailableTTL).UnixMilli(), unlockUnavailable
	}
	if err := c.writeState(st); err != nil {
		WriteLog("unlock coordinator: record outcome failed: %v", err)
	}
}

type unlockAnswer struct {
	pass string
	err  error
}

func (c *unlockCoordinator) promptLoop(req unlockRequest, deadlineMS int64) string {
	remaining := time.Duration(deadlineMS-c.now().UnixMilli()) * time.Millisecond
	if remaining <= 0 {
		return unlockTimeout
	}
	ctx, cancel := context.WithTimeout(unlockLifecycle(), remaining)
	defer cancel()

	title, body := c.unlockText(req)
	if err := c.notify(unlockNotifyTitle, body); err != nil {
		WriteLog("unlock notification failed: %v", err) // non-fatal: the prompt is the approval
	}
	desc := body + "\n\nType the OmaSeal passphrase to unlock for the session."

	for try := 1; try <= unlockMaxTries; try++ {
		d := desc
		if try > 1 {
			d = "Wrong passphrase, try " + unlockDigit(try) + " of " + unlockDigit(unlockMaxTries) + ".\n\n" + desc
		}
		ch := make(chan unlockAnswer, 1)
		go func() {
			pass, err := c.prompt(ctx, title, passphrasePromptLabel, d)
			ch <- unlockAnswer{pass, err}
		}()
		var ans unlockAnswer
		select {
		case ans = <-ch:
		case <-ctx.Done():
			return unlockTimeout // the dialog is bound to ctx and closes with it
		}
		if ans.err != nil {
			switch {
			case errors.Is(ans.err, errNoGUIPrompter) || errors.Is(ans.err, errGUIDisabled):
				return unlockUnavailable
			case ctx.Err() != nil || !c.now().Before(time.UnixMilli(deadlineMS)):
				// guiPromptDesc returns one error for cancel and timeout.
				return unlockTimeout
			case errors.Is(ans.err, errPromptCancelled):
				return unlockDeclined
			default:
				// A prompter that failed is not a decision by the owner.
				return unlockUnavailable
			}
		}
		if ans.pass == "" {
			continue
		}
		if err := c.unlock(ans.pass); err != nil {
			continue
		}
		return unlockOK
	}
	return unlockDeclined
}

// unlockText builds the title, and the labelled body shared by the prompt and
// the notification, only from sanitized parts (KTD5).
func (c *unlockCoordinator) unlockText(req unlockRequest) (title, body string) {
	agent := sanitizeUnlockPart(req.Agent, 48)
	title = "OmaSeal: unlock for " + agent
	secret := sanitizeUnlockSecret(req.Service, req.Account, 96)
	body = "Requested by (claimed): " + agent +
		"\nObserved process: " + sanitizeUnlockPart(c.observed(), 48) +
		"\nTool: " + sanitizeUnlockPart(req.Tool, 48) +
		"\nSecret: " + secret
	return title, body
}

// sanitizeUnlockPart reduces untrusted text to [A-Za-z0-9._-], max n runes,
// replacing anything else with '_'. Empty becomes "unknown".
func sanitizeUnlockPart(s string, n int) string {
	return sanitizeUnlockWith(s, n, false)
}

func sanitizeUnlockWith(s string, n int, secret bool) string {
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= n {
			break
		}
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
		if secret && (r == '/' || r == '@' || r == ':' || r == '+') {
			ok = true
		}
		if !ok {
			r = '_'
		}
		b.WriteRune(r)
		count++
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// sanitizeUnlockSecret renders service/account, capped at n runes in total.
func sanitizeUnlockSecret(service, account string, n int) string {
	s := sanitizeUnlockWith(service, n, true) + "/" + sanitizeUnlockWith(account, n, true)
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return s
}

func unlockDigit(n int) string { return string(rune('0' + n)) } // tries are 1..3

func newUnlockReqID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// --- default seam implementations ------------------------------------------

func nativeSessionLive() bool {
	ns, ok := currentStore.(*nativeStore)
	return ok && ns.sessionLive()
}

// unlockSessionsLive is the coordinator's success test: an unlock counts only
// once both the native session and the agent session are live, so a caller
// never sees ok in the gap between the two writes, and a native session left
// without an agent session still prompts.
func unlockSessionsLive() bool {
	if !nativeSessionLive() {
		return false
	}
	exp, ok := readSessionExpiry()
	return ok && agentNow().Before(exp)
}

func nativeStoreSupportsUnlock() bool {
	_, ok := currentStore.(*nativeStore)
	return ok
}

// realUnlockWithPassphrase is the `omaseal agent unlock --passphrase-stdin`
// path: one expiry from unlockExpiryAt for the native session and the agent
// session (R2). A failed agent-session write clears the native session so
// nothing is left half-open.
func realUnlockWithPassphrase(pass string) error {
	ns, ok := currentStore.(*nativeStore)
	if !ok {
		return errors.New("passphrase unlock requires backend: native")
	}
	expiry := unlockExpiryAt(agentNow())
	if err := ns.unlockIdentity(pass, expiry); err != nil {
		WriteLog("presence: passphrase unlock failed (on-demand prompt)")
		return err
	}
	if err := writeSessionExpiry(expiry); err != nil {
		_ = ns.clearNativeSession()
		return err
	}
	WriteLog("presence: passphrase-verified agent unlock (on-demand prompt)")
	return nil
}

func pidIsAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// screenLockedProbe is the direct lock-state check the watcher also uses:
// omarchy-hyprland-session-locked (exit 0 = locked), else logind LockedHint.
func screenLockedProbe() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if p, err := exec.LookPath("omarchy-hyprland-session-locked"); err == nil {
		return exec.CommandContext(ctx, p).Run() == nil
	}
	if p, err := exec.LookPath("loginctl"); err == nil {
		sid := os.Getenv("XDG_SESSION_ID")
		if sid == "" {
			sid = "self"
		}
		out, err := exec.CommandContext(ctx, p, "show-session", sid, "-p", "LockedHint", "--value").Output()
		return err == nil && strings.TrimSpace(string(out)) == "yes"
	}
	return false
}

// tryLockFile takes an exclusive non-blocking flock on path (0600). The
// kernel drops it if the holder dies, which is what makes takeover safe.
func tryLockFile(path string) (*os.File, bool, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return f, true, nil
}

func unlockFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	f.Close()
}
