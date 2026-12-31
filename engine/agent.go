package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/duketopceo/OmaSeal/engine/ui"
)

const (
	agentConfigDirName = "omaseal"
	agentPolicyFile    = "agent.json"
	agentSessionFile   = "session"
	// agentSessionStartFile records when the current unlock began (unix
	// seconds, non-secret, 0600) so keep-alive can enforce the hard cap.
	agentSessionStartFile = "session-start"

	// defaultMaxUnlockWindow is the hard ceiling on one unlock: neither the
	// agent nor the native session may be slid past unlock start + this.
	defaultMaxUnlockWindow = 16 * time.Hour
	minMaxUnlockHours      = 1
	maxMaxUnlockHours      = 24
)

// agentNow is the clock for session minting and renewal; tests inject it.
var agentNow = func() time.Time { return time.Now().UTC() }

// AgentPolicy is the user-controlled gate for agent/MCP access.
// mode:
//   - "open"  : agents can read and write secrets freely. Opt-in only — the
//     default for a missing policy is "ask", never "open".
//   - "ask"   : agents need a live session before any MCP tool that touches
//     secrets. A session is minted by `omaseal agent unlock` (biometric if
//     available) OR by any passphrase-verified store unlock — CLI get/set,
//     the panel's unlock field, or a Secret Service Prompt through the
//     provider daemon — because a correct passphrase is the same presence
//     proof. `omaseal agent lock` revokes the session file.
//   - "lock"  : agents cannot access secrets at all. The provider daemon
//     fails closed too — per-call gate, live sessions included.
//
// primary_agent is the user's main agent; agents lists the assigned defaults.
// Both are used by `omaseal mcp install-detected` and `omaseal setup` so the
// agents the user actually runs are wired to OmaSeal automatically.
//
// allow_ungated is the deliberate opt-out from user-presence confirmation in
// ask mode (no biometric + no GUI prompter available). It is set only by
// `omaseal agent mode ask --ungated` and cleared by any other `agent mode`
// invocation, so it is never on silently.
type AgentPolicy struct {
	PromptRoute    string `json:"prompt_route,omitempty"`
	Mode           string `json:"mode"`
	SessionMinutes int    `json:"session_minutes"`
	KeepAlive      bool   `json:"keep_alive,omitempty"`
	AllowUngated   bool   `json:"allow_ungated,omitempty"`
	// MaxUnlockHours is the hard cap on one unlock window, keep-alive
	// included. Valid range 1..24; anything else (or absent) means the
	// 16h default. See maxUnlockWindow.
	MaxUnlockHours int      `json:"max_unlock_hours,omitempty"`
	PrimaryAgent   string   `json:"primary_agent,omitempty"`
	Agents         []string `json:"agents,omitempty"`
}

// defaultAgentPolicy is the fail-closed baseline: a missing policy file means
// agents must unlock before touching secrets. "open" exists only when the
// user writes it explicitly. An invalid mode in a present file also resolves
// to this default, so corruption fails closed too.
func defaultAgentPolicy() AgentPolicy {
	return AgentPolicy{Mode: "ask", SessionMinutes: 15}
}

// omasealConfigDir resolves $XDG_CONFIG_HOME/omaseal (or ~/.config/omaseal)
// without creating it — write paths layer MkdirAll on top so reads never
// conjure the directory as a side effect.
func omasealConfigDir() string {
	base := svcXDGDir("XDG_CONFIG_HOME", ".config")
	if base == "" {
		return ""
	}
	return filepath.Join(base, agentConfigDirName)
}

func agentConfigDir() string {
	dir := omasealConfigDir()
	if dir == "" {
		return ""
	}
	_ = os.MkdirAll(dir, 0700)
	return dir
}

func agentPolicyPath() string {
	return filepath.Join(agentConfigDir(), agentPolicyFile)
}

func loadAgentPolicy() (AgentPolicy, error) {
	path := agentPolicyPath()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return defaultAgentPolicy(), nil
		}
		return defaultAgentPolicy(), err
	}
	var p AgentPolicy
	if err := json.Unmarshal(data, &p); err != nil {
		return defaultAgentPolicy(), err
	}
	if !isValidMode(p.Mode) {
		p.Mode = defaultAgentPolicy().Mode
	}
	if p.SessionMinutes <= 0 {
		p.SessionMinutes = defaultAgentPolicy().SessionMinutes
	}
	if !validMaxUnlockHours(p.MaxUnlockHours) {
		p.MaxUnlockHours = 0 // invalid -> default (16h)
	}
	return p, nil
}

func validMaxUnlockHours(h int) bool {
	return h >= minMaxUnlockHours && h <= maxMaxUnlockHours
}

// maxUnlockWindow is the effective hard cap for one unlock.
func (p AgentPolicy) maxUnlockWindow() time.Duration {
	if validMaxUnlockHours(p.MaxUnlockHours) {
		return time.Duration(p.MaxUnlockHours) * time.Hour
	}
	return defaultMaxUnlockWindow
}

// sessionWindow is the policy's unlock window; 15 minutes when unset.
func (p AgentPolicy) sessionWindow() time.Duration {
	if p.SessionMinutes <= 0 {
		return defaultNativeTTL
	}
	return time.Duration(p.SessionMinutes) * time.Minute
}

// unlockExpiryAt computes THE expiry for an unlock that begins at now: now +
// SessionMinutes (15m fallback), clamped to now + the hard cap. Every unlock
// path computes it once and hands the same instant to the native session and
// the agent session, so the two windows can never drift apart.
func unlockExpiryAt(now time.Time) time.Time {
	p, _ := loadAgentPolicy() // defaults on any error
	window := p.sessionWindow()
	if p.Mode == "lock" {
		// Agents are refused in lock mode, so a long window would only keep
		// key material on tmpfs with no one to serve: stay at the short TTL.
		window = defaultNativeTTL
	}
	exp := now.Add(window)
	if limit := now.Add(p.maxUnlockWindow()); exp.After(limit) {
		exp = limit
	}
	return exp
}

func sessionStartPath(dir string) string {
	return filepath.Join(dir, agentSessionStartFile)
}

// writeSessionStart records the unlock start time under dir (0600).
func writeSessionStart(dir string, start time.Time) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return atomicWriteSharedFile(sessionStartPath(dir), []byte(strconv.FormatInt(start.Unix(), 10)), 0o600)
}

func readSessionStart(dir string) (time.Time, bool) {
	data, err := os.ReadFile(sessionStartPath(dir))
	if err != nil {
		return time.Time{}, false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || ts <= 0 {
		return time.Time{}, false
	}
	return time.Unix(ts, 0).UTC(), true
}

// updateAgentPolicy serializes writers across processes, even when their
// runtime directories differ. Keep dialogs outside the lock and pass the
// policy they were based on as expected. Edits replace fields, not slice elements.
func updateAgentPolicy(expected *AgentPolicy, edit func(*AgentPolicy)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	release, err := acquireFileGate(ctx, agentPolicyPath()+".lock", nil)
	if err != nil {
		return fmt.Errorf("lock agent policy: %w", err)
	}
	defer release()
	current, err := loadAgentPolicy()
	if err != nil {
		return err
	}
	if expected != nil && !reflect.DeepEqual(*expected, current) {
		return errors.New("agent policy changed; retry the command")
	}
	next := current
	edit(&next)
	if reflect.DeepEqual(current, next) {
		return nil
	}
	return saveAgentPolicy(next)
}

func demoteOpenPolicy() error {
	return updateAgentPolicy(nil, func(p *AgentPolicy) {
		if p.Mode == "open" {
			p.Mode, p.AllowUngated = "ask", false
		}
	})
}

// saveAgentPolicy requires the policy lock outside isolated test setup.
func saveAgentPolicy(p AgentPolicy) error {
	path := agentPolicyPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeFileMode(path, data, 0600)
}

// loadAgentPolicyOrDefault returns the persisted policy, or defaults when the
// file is missing/unreadable. Use for display paths; CheckAgentOperation must
// keep using loadAgentPolicy so a corrupt policy fails closed there.
func loadAgentPolicyOrDefault() AgentPolicy {
	p, _ := loadAgentPolicy()
	return p
}

func isValidMode(mode string) bool {
	switch mode {
	case "open", "ask", "lock":
		return true
	}
	return false
}

// agentRuntimeDir returns a per-user, non-persistent directory for the session
// token. Prefer XDG_RUNTIME_DIR (tmpfs) so the session is cleared on logout.
func agentRuntimeDir() string {
	if runtime.GOOS == "windows" && os.Getenv("XDG_RUNTIME_DIR") == "" {
		base, err := os.UserCacheDir()
		if err != nil || !filepath.IsAbs(base) {
			return "NUL:\\omaseal"
		}
		dir := filepath.Join(base, "OmaSeal", "runtime")
		if err := os.MkdirAll(dir, 0700); err != nil {
			return "NUL:\\omaseal"
		}
		return dir
	}
	if base := os.Getenv("XDG_RUNTIME_DIR"); base != "" {
		dir := filepath.Join(base, agentConfigDirName)
		_ = os.MkdirAll(dir, 0700)
		return dir
	}
	dir := fmt.Sprintf("/tmp/%s-%d", agentConfigDirName, os.Getuid())
	_ = os.MkdirAll(dir, 0700)
	return dir
}

func agentSessionPath() string {
	return filepath.Join(agentRuntimeDir(), agentSessionFile)
}

// writeSessionExpiry mints the agent session. It is only called by unlock
// paths, so it also records the unlock start that bounds keep-alive.
func writeSessionExpiry(expiry time.Time) error {
	if err := writeSessionStart(agentRuntimeDir(), agentNow()); err != nil {
		return err
	}
	path := agentSessionPath()
	return writeFileMode(path, []byte(sessionExpiryText(expiry)), 0600)
}

// mintAgentSessionIfAsk arms the agent session after a passphrase-verified
// store unlock (any path: TTY/GUI prompt inside list/get, panel field). A
// correct passphrase is the same presence proof UnlockAgent relies on, so
// ask-mode callers get one unlock for the store and the agent window alike.
// Mode "lock" still denies agents; mode "open" needs no session. Never
// replaces any existing session: an unlock is a fresh presence proof, and the
// agent expiry must equal the native expiry the caller just seeded (expiry is
// computed once by the caller via unlockExpiryAt).
func mintAgentSessionIfAsk(expiry time.Time) {
	p, err := loadAgentPolicy()
	if err != nil || p.Mode != "ask" {
		return
	}
	if err := writeSessionExpiry(expiry); err != nil {
		WriteLog("agent session mint after store unlock failed: %v", err)
		return
	}
	// The unlock also armed same-UID agents — say so on stderr (stdout can
	// carry a secret) so the grant is never silent.
	fmt.Fprintf(os.Stderr, "omaseal: store unlock armed the agent session until %s — `omaseal agent lock` revokes\n", expiry.Local().Format("15:04"))
}

// renewSessionExpiry updates an existing session file in place. Unlike
// writeSessionExpiry it never creates the file, so a keep-alive renewal can
// never resurrect a session revoked by `agent lock` mid-operation. The
// payload is fixed-width and written in one call so a concurrent reader can
// never observe a torn (empty or partial) expiry.
func renewSessionExpiry(expiry time.Time) error {
	f, err := os.OpenFile(agentSessionPath(), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.Write([]byte(sessionExpiryText(expiry)))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// sessionExpiryText renders an expiry as a zero-padded fixed-width unix
// timestamp so in-place renewals always overwrite a same-length record.
func sessionExpiryText(expiry time.Time) string {
	return fmt.Sprintf("%020d", expiry.Unix())
}

func readSessionExpiry() (time.Time, bool) {
	data, err := os.ReadFile(agentSessionPath())
	if err != nil {
		return time.Time{}, false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(ts, 0).UTC(), true
}

// wipeAgentSession removes the agent session expiry and the unlock-start
// record from the agent runtime dir. Missing files are fine.
func wipeAgentSession() error {
	return errors.Join(removeIfExists(agentSessionPath()), removeIfExists(sessionStartPath(agentRuntimeDir())))
}

func clearAgentSession() error {
	cancelErr := removeIfExists(requestPath())
	var nerr error
	dirs := []string{agentRuntimeDir()}
	if ns, ok := currentStore.(*nativeStore); ok {
		nerr = ns.clearNativeSession()
		if ns.runtimeDir != dirs[0] {
			dirs = append(dirs, ns.runtimeDir)
		}
	} else {
		// No native store in this process (keyring backend, or a CLI that
		// never selected one): still wipe session files a native unlock may
		// have left in the runtime dir.
		nerr = wipeNativeSessionFiles(dirs[0])
	}
	errs := []error{cancelErr, nerr, wipeAgentSession(), removeIfExists(svcUnlockEpochPath())}
	for _, d := range dirs {
		errs = append(errs, removeIfExists(sessionStartPath(d)))
	}
	// The unlock-epoch marker is how a running provider daemon revokes a
	// prompt-derived in-memory unlock — agent lock must reach it too.
	return errors.Join(errs...)
}

// lockAllSessions drops all active sessions and demotes an open policy to
// ask — LockAgent's non-printing core, shared with the lock-watch path
// (`omaseal agent watch` calls it on every OS lock/sleep event).
func lockAllSessions() error {
	// A desktop commit must finish before the final clear. Interactive
	// terminal unlocks can hold this gate while waiting for human input.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	release, err := acquireUnlockGate(ctx, nil)
	if err != nil {
		return errors.Join(fmt.Errorf("revocation incomplete: %w; retry locking", err), clearAgentSession(), demoteOpenPolicy())
	}
	defer release()
	return errors.Join(clearAgentSession(), demoteOpenPolicy())
}

// AgentMode returns the current mode for use in status/CLI output.
func AgentMode() string {
	p := loadAgentPolicyOrDefault()
	return p.Mode
}

// CheckAgentOperation returns an error if the current agent policy forbids op.
// op is one of: list, get, resolve, set, delete.
func CheckAgentOperation(op string) error {
	p, err := loadAgentPolicy()
	if err != nil {
		return newError("agent_policy_read", "omaseal doctor", fmt.Errorf("cannot load agent policy: %w", err))
	}

	switch p.Mode {
	case "open":
		return nil
	case "lock":
		return newError("agent_locked", "omaseal agent mode open", fmt.Errorf("agent access is locked"))
	case "ask":
		if agentSessionActive(p) {
			return nil
		}
		return unauthorizedOrUnreachable(fmt.Errorf("agent must unlock before %s", op))
	}
	return nil
}

// agentSessionActive reports whether an unlock session is currently valid.
// With keep-alive on, each authorized check slides the window forward.
func agentSessionActive(p AgentPolicy) bool {
	expiry, ok := readSessionExpiry()
	if !ok || !agentNow().Before(expiry) {
		return false
	}
	if p.KeepAlive {
		renewUnlockWindow(p, expiry)
	}
	return true
}

// renewUnlockWindow slides the agent expiry and, when a live native session
// exists, the native session expiry to the SAME new instant: now +
// SessionMinutes, clamped to unlock start + the hard cap. Without a recorded
// start (a session minted before the cap existed) it renews nothing — the
// conservative choice. It never creates a session of either kind and never
// shortens one.
func renewUnlockWindow(p AgentPolicy, current time.Time) {
	dir := agentRuntimeDir()
	if ns, ok := currentStore.(*nativeStore); ok {
		dir = ns.runtimeDir
	}
	now := agentNow()
	start, ok := readSessionStart(agentRuntimeDir())
	if !ok {
		return
	}
	next := now.Add(p.sessionWindow())
	if limit := start.Add(p.maxUnlockWindow()); next.After(limit) {
		next = limit
	}
	if !next.After(current) {
		return // already at (or past) the cap
	}
	_ = renewSessionExpiry(next)
	_ = renewNativeSessionExpiry(dir, next, now)
}

// SetAgentMode changes the persistent agent policy, preserving keep-alive,
// primary, and default-agent assignments. allowUngated opts ask mode out of
// user-presence confirmation — it is only meaningful with "ask" and is reset
// to false by every call that does not explicitly pass it.
func SetAgentMode(mode string, sessionMinutes int, allowUngated bool) error {
	return setAgentModeIfCurrent(nil, mode, sessionMinutes, allowUngated)
}

// The CLI evaluates even apparently harmless transitions against a snapshot:
// an open -> open request must not undo a demotion that raced the command.
func changeAgentMode(ctx context.Context, mode string, minutes int, ungated bool) error {
	original, err := loadAgentPolicy()
	if err != nil {
		return err
	}
	if err := gateModeChange(ctx, original, mode, ungated); err != nil {
		return fmt.Errorf("mode change denied: %w", err)
	}
	return setAgentModeIfCurrent(&original, mode, minutes, ungated)
}

func setAgentModeIfCurrent(expected *AgentPolicy, mode string, sessionMinutes int, allowUngated bool) error {
	if !isValidMode(mode) {
		return fmt.Errorf("invalid mode %q; use open, ask, or lock", mode)
	}
	return updateAgentPolicy(expected, func(p *AgentPolicy) {
		p.Mode = mode
		p.AllowUngated = mode == "ask" && allowUngated
		if sessionMinutes > 0 {
			p.SessionMinutes = sessionMinutes
		}
	})
}

// modeChangeWeakens reports whether switching policy p to (mode, ungated)
// lowers the protection the agent boundary currently has. Those transitions
// are what a prompt-injected agent would run to defeat ask mode, so they go
// through the presence gate; strengthening changes are always free.
func modeChangeWeakens(p AgentPolicy, mode string, ungated bool) bool {
	switch {
	case mode == "open" && p.Mode != "open":
		return true
	case ungated && !p.AllowUngated:
		return true // opting ask out of presence confirmation weakens it
	case p.Mode == "lock" && mode == "ask":
		return true // lock -> ask re-enables agent access
	}
	return false
}

// modeChangeConfirmTimeout bounds how long `agent mode` waits for the user to
// answer a loosening-confirm. A variable so tests can shorten it.
var modeChangeConfirmTimeout = 60 * time.Second

// gateModeChange runs the presence chain for weakening mode transitions.
// No mechanism = refuse: the earlier warn-and-allow made the gate an env
// check, since a caller can suppress every prompter via its own environment
// (OMASEAL_GUI_PROMPT=off, stripped DISPLAY). Genuinely headless machines
// keep a deliberate escape hatch — editing agent.json directly — which
// requires filesystem intent, not just a flag.
func gateModeChange(ctx context.Context, p AgentPolicy, mode string, ungated bool) error {
	if !modeChangeWeakens(p, mode, ungated) {
		return nil
	}
	reason := "change agent mode to " + mode
	if ungated {
		reason += " --ungated"
	}

	// The confirm is a dialog on the user's desktop. Launched somewhere nobody
	// can see it (an SSH session on a machine whose display variables are set,
	// a service), it used to wait out the full GUI timeout in silence. Bound
	// the wait and say what is being waited for.
	cctx, cancel := context.WithTimeout(ctx, modeChangeConfirmTimeout)
	defer cancel()
	// Say what is being waited for only once the wait is noticeable, so an
	// instant refusal (no mechanism at all) stays a single clear error.
	notice := time.AfterFunc(2*time.Second, func() {
		fmt.Fprintf(os.Stderr, "Waiting up to %s for you to confirm \"%s\" (fingerprint, or a dialog on your desktop)…\n",
			modeChangeConfirmTimeout.Round(time.Second), reason)
	})
	err := runPresenceChain(cctx, reason)
	notice.Stop()
	if errors.Is(cctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		WriteLog("presence: no answer to %q within %s — refused", reason, modeChangeConfirmTimeout)
		return fmt.Errorf("%w: nobody confirmed within %s.\n  The confirmation appears on the desktop session; run this from a terminal on that desktop, or answer the dialog in time.\n  Headless machines: edit %s directly (deliberate, filesystem-level opt-out)",
			errPresenceDenied, modeChangeConfirmTimeout.Round(time.Second), agentPolicyPath())
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errNoPresenceMechanism):
		WriteLog("presence: no mechanism to confirm mode change to %s — refused", mode)
		return fmt.Errorf("%w — refusing a weaker agent mode.\n  Headless machines: edit %s directly (deliberate, filesystem-level opt-out)", errNoPresenceMechanism, agentPolicyPath())
	default:
		return err
	}
}

// readPassphraseStdin supplies the --passphrase-stdin value — a stub seam for
// tests. A TTY refuses (typed input would echo); piped input is read with a
// deadline so a held-open pipe can't hang the caller.
var readPassphraseStdin = func() (string, error) {
	if stdinIsTTY() {
		return "", errors.New("--passphrase-stdin requires piped input; run `omaseal agent unlock` for a masked prompt")
	}
	s, err := readSecretFrom(os.Stdin, 30*time.Second)
	return strings.TrimRight(s, "\r\n"), err
}

// readPassphraseTTY is a test seam around nativePassphrasePromptTTY.
var readPassphraseTTY = nativePassphrasePromptTTY

// unlockKeyringCollection unlocks the Secret Service login collection (the
// store on backend: secretservice). keyringStore runs the unlock with its
// prompt-scale timeout. A var so tests never dial a real bus.
var unlockKeyringCollection = func() error {
	_, _, err := keyringStore()
	return err
}

func commitNativeAgentSession(ns *nativeStore, ask bool, expiry time.Time, channel string) error {
	if ask {
		if err := writeSessionExpiry(expiry); err != nil {
			if cerr := ns.clearNativeSession(); cerr != nil {
				return fmt.Errorf("%w (native session material remains: %v)", err, cerr)
			}
			return err
		}
		WriteLog("presence: passphrase-verified agent unlock (%s)", channel)
		printAgentUnlocked(expiry)
	} else {
		WriteLog("presence: passphrase-verified store unlock (%s, mode open)", channel)
		fmt.Println("Agent mode is open; no agent session is needed.")
	}
	fmt.Println("Native store unlocked for the same window.")
	return nil
}

// UnlockAgent creates a time-bounded session after a user-presence
// confirmation the calling process cannot answer itself (fingerprint, then
// GUI confirm). With no presence mechanism it fails closed unless the policy
// carries the deliberate allow_ungated opt-out.
//
// passphraseStdin is the panel/GUI path, and interactive TTY on backend: native
// is the CLI/SSH path: the passphrase is read from stdin or the masked TTY
// prompt and unlockIdentity verifies it cryptographically — a correct
// passphrase IS presence proof stronger than a dialog click, so the GUI/TouchID
// presence chain is skipped. Only meaningful on the native backend, and the
// agent session is written only after the store verifies the passphrase.
// Non-TTY callers and non-native backends keep the requireUserPresence +
// withUnlockGate flow.
func UnlockAgent(passphraseStdin bool) error {
	p, err := loadAgentPolicy()
	if err != nil {
		return err
	}
	if p.Mode == "lock" {
		return fmt.Errorf("agent mode is locked; run `omaseal agent mode ask` (or open) first")
	}
	// One unlock: the store opens in every mode but lock. The agent session
	// exists only in ask mode — open mode needs none.
	ask := p.Mode == "ask"

	if passphraseStdin {
		ns, ok := currentStore.(*nativeStore)
		if !ok {
			return errors.New("--passphrase-stdin requires backend: native")
		}
		pass, err := readPassphraseStdin()
		if err != nil {
			return fmt.Errorf("read passphrase: %w", err)
		}
		if pass == "" {
			return errors.New("empty passphrase on stdin")
		}
		expiry := unlockExpiryAt(agentNow())
		if err := ns.unlockIdentity(pass, expiry); err != nil {
			WriteLog("presence: passphrase unlock failed (stdin)")
			return fmt.Errorf("native store unlock: %w", err)
		}
		return commitNativeAgentSession(ns, ask, expiry, "stdin")
	}

	if ns, ok := currentStore.(*nativeStore); ok && stdinIsTTY() {
		// The typed passphrase is this command's presence proof, so it is
		// asked even when the store is already unlocked; the gate only keeps
		// it from prompting while another prompt is open.
		return withUnlockGate(context.Background(), cliGateNotice,
			func() bool { return false },
			func() error {
				const maxAttempts = 3
				for attempt := 1; attempt <= maxAttempts; attempt++ {
					pass, err := readPassphraseTTY("OmaSeal store passphrase (decrypts secrets for this window)")
					if err != nil {
						return fmt.Errorf("read passphrase: %w", err)
					}
					if pass == "" {
						return errors.New("empty passphrase")
					}
					expiry := unlockExpiryAt(agentNow())
					if err := ns.unlockIdentity(pass, expiry); err != nil {
						if codeFromError(err) == "unlock_denied" && attempt < maxAttempts {
							fmt.Fprintf(os.Stderr, "incorrect passphrase — %d attempt(s) left.\n", maxAttempts-attempt)
							continue
						}
						WriteLog("presence: passphrase unlock failed (tty)")
						return fmt.Errorf("native store unlock: %w", err)
					}
					return commitNativeAgentSession(ns, ask, expiry, "tty")
				}
				return nil
			})
	}

	// Ask mode arms agents, so it needs a presence proof the caller cannot
	// answer itself. Open mode grants agents nothing new: the store's own
	// prompt (passphrase, or the keyring's unlock dialog) is the proof.
	// The window starts after the (possibly slow) presence prompt; in open
	// mode it starts when the store passphrase is accepted.
	var expiry time.Time
	if ask {
		if err := requireUserPresence(context.Background(), "agent unlock", p); err != nil {
			return fmt.Errorf("agent unlock denied: %w", err)
		}
		expiry = unlockExpiryAt(agentNow())
		if err := writeSessionExpiry(expiry); err != nil {
			return err
		}
		printAgentUnlocked(expiry)
	}

	// Native backend: the agent session alone doesn't give agents a
	// decryption path — seed the tmpfs session identity under the same
	// expiry so Get can unwrap for the window. Prompts on the TTY, or a
	// masked GUI prompt when a graphical session has no TTY (e.g. the
	// panel's Unlock button); only truly headless callers land here.
	if ns, native := currentStore.(*nativeStore); native {
		alreadyUnlocked := false
		gerr := withUnlockGate(context.Background(), cliGateNotice,
			func() bool {
				alreadyUnlocked = ns.loadSession() == nil
				return alreadyUnlocked
			},
			func() error {
				const maxAttempts = 3
				for attempt := 1; attempt <= maxAttempts; attempt++ {
					pass, err := nativePassphrasePrompt("OmaSeal store passphrase (decrypts secrets for this window)")
					// Open mode has no agent session to fall back on: a store that
					// stays locked is a failed unlock, not a warning.
					if err != nil && !ask {
						return fmt.Errorf("native store still locked: prompt failed: %w", err)
					}
					if pass == "" && !ask {
						return errors.New("native store still locked: empty passphrase")
					}
					if err != nil {
						fmt.Fprintf(os.Stderr, "warning: native store still locked — prompt failed: %v; re-run `omaseal agent unlock` to retry.\n", err)
						return nil
					}
					if pass == "" {
						fmt.Fprintln(os.Stderr, "warning: native store still locked — empty passphrase; re-run `omaseal agent unlock` to retry.")
						return nil
					}
					if !ask {
						expiry = unlockExpiryAt(agentNow())
					} else if !agentNow().Before(expiry) {
						// The ask-mode window ran out while this unlock waited on
						// the gate or the prompt: start a fresh one for both
						// sessions so they still end together.
						expiry = unlockExpiryAt(agentNow())
						if err := writeSessionExpiry(expiry); err != nil {
							return err
						}
					}
					if err := ns.unlockIdentity(pass, expiry); err != nil {
						if codeFromError(err) == "unlock_denied" && attempt < maxAttempts {
							fmt.Fprintf(os.Stderr, "incorrect passphrase — %d attempt(s) left.\n", maxAttempts-attempt)
							continue
						}
						return fmt.Errorf("native store unlock: %w", err)
					}
					if !ask {
						fmt.Println("Agent mode is open; no agent session is needed.")
					}
					fmt.Println("Native store unlocked for the same window.")
					return nil
				}
				return nil
			})
		if gerr != nil {
			if ask && codeFromError(gerr) == "unlock_pending" {
				// As with a failed store prompt in ask mode, the agent session
				// stays; the prompt that is still open will unlock the store.
				fmt.Fprintln(os.Stderr, "warning: native store still locked (unlock_pending) — another unlock prompt is open; answer it to unlock the store.")
			}
			return gerr
		}
		if alreadyUnlocked {
			if err := reportNativeAlreadyUnlocked(ns, ask); err != nil {
				return err
			}
		}
	} else if _, ok := currentStore.(ssStore); ok {
		// Secret Service backend: unlock the login collection too, so one
		// unlock covers the store as well. In ask mode a failure is a
		// warning — the agent session stays valid; in open mode it is the
		// whole command, so it fails.
		if err := unlockKeyringCollection(); err != nil {
			if !ask {
				return fmt.Errorf("keyring still locked: %w", err)
			}
			fmt.Fprintf(os.Stderr, "warning: keyring still locked (%s): %v\n", codeFromError(err), err)
		} else {
			fmt.Println("Keyring unlocked.")
		}
	}
	return nil
}

func printAgentUnlocked(expiry time.Time) {
	if ui.Fancy(os.Stdout) {
		fmt.Fprintf(os.Stdout, "  %s  %s  %s (%d minutes)\n", ui.Mark(os.Stdout, "ok"), ui.Accent(os.Stdout, "Agent access unlocked until"), expiry.Format(time.RFC3339), int(expiry.Sub(agentNow()).Round(time.Minute)/time.Minute))
		return
	}
	fmt.Printf("Agent access unlocked until %s (%d minutes).\n", expiry.Format(time.RFC3339), int(expiry.Sub(agentNow()).Round(time.Minute)/time.Minute))
}

// LockAgent revokes any active agent session and, if mode is not locked, sets
// the persistent policy to ask so the next access requires re-authorization.
func LockAgent() error {
	if err := lockAllSessions(); err != nil {
		return err
	}
	fmt.Println("Agent session cleared. Agent mode is now " + AgentMode() + ".")
	return nil
}

// PrintAgentStatus writes the current policy and session state to stderr.
func PrintAgentStatus() {
	p, err := loadAgentPolicy()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot load agent policy: %v\n", err)
		return
	}
	out := os.Stderr
	fancy := ui.Fancy(out)
	if fancy {
		ui.Section(out, "▟█▙  OmaSeal / Agent access", ui.Width(out))
	}
	field := func(name, value string) {
		if !fancy {
			fmt.Fprintf(out, "%-18s%s\n", name+":", value)
			return
		}
		fmt.Fprintf(out, "  %s  %s\n", ui.Dim(out, fmt.Sprintf("%-16s", name)), strings.TrimPrefix(ui.Wrap(value, ui.Width(out), 20), strings.Repeat(" ", 20)))
	}
	field("agent mode", p.Mode)
	field("session minutes", strconv.Itoa(p.SessionMinutes))
	field("window", windowSummary(p))
	field("prompts", promptRoute(p))
	keepAlive := "off"
	if p.KeepAlive {
		keepAlive = "on"
	}
	field("keep-alive", keepAlive)
	if p.PrimaryAgent != "" {
		field("primary agent", p.PrimaryAgent)
	}
	if len(p.Agents) > 0 {
		field("default agents", strings.Join(p.Agents, ", "))
	}
	if p.Mode == "ask" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		field("presence gate", presenceMechanism(ctx, p, fprintdUsableFunc(ctx)))
		cancel()
		if p.AllowUngated {
			fmt.Fprintln(os.Stderr, "allow_ungated:    on (deliberate — unlock proceeds without confirmation when no mechanism is available)")
		}
	}
	expiry, ok := readSessionExpiry()
	if ok && time.Now().UTC().Before(expiry) {
		field("session", "active until "+expiry.Format(time.RFC3339))
	} else {
		field("session", "none")
	}
}

// agentStatusJSON returns the policy and session state as a JSON object for
// panels, plugins, and scripts.
func agentStatusJSON() (string, error) {
	p, err := loadAgentPolicy()
	if err != nil {
		return "", err
	}
	agents := p.Agents
	if agents == nil {
		agents = []string{} // JSON contract: always an array, never null
	}
	backend := "secretservice"
	if _, ok := currentStore.(*nativeStore); ok {
		backend = "native"
	}
	out := map[string]any{
		"mode":            p.Mode,
		"session_minutes": p.SessionMinutes,
		"keep_alive":      p.KeepAlive,
		"session_active":  false,
		"primary_agent":   p.PrimaryAgent,
		"agents":          agents,
		// Panels key their unlock UX off this: native needs an inline
		// passphrase field feeding --passphrase-stdin; secretservice's
		// presence dialog asks for nothing.
		"backend": backend,
	}
	if invokedVerb == "status" {
		out["max_unlock_hours"] = int(p.maxUnlockWindow() / time.Hour)
		out["prompt_route"] = promptRoute(p)
		out["request_pending"] = requestPending()
		if ns, ok := currentStore.(*nativeStore); ok {
			out["store_session_active"] = ns.sessionLive()
		}
	}
	// The presence probe spawns subprocesses; only ask mode consumes the fields.
	if p.Mode == "ask" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		usable := fprintdUsableFunc(ctx)
		out["fprintd_available"] = usable
		out["allow_ungated"] = p.AllowUngated
		out["presence_gate"] = presenceMechanism(ctx, p, usable)
		cancel()
	}
	if expiry, ok := readSessionExpiry(); ok && time.Now().UTC().Before(expiry) {
		out["session_active"] = true
		out["session_expires"] = expiry.Format(time.RFC3339)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func unknownAgentError(name string) error {
	return fmt.Errorf("unknown agent %q; try %s", name, strings.Join(canonicalAgentNames(), ", "))
}

// SetPrimaryAgent records the user's main agent.
func SetPrimaryAgent(name string) error {
	spec, ok := findAgentSpec(name)
	if !ok {
		return unknownAgentError(name)
	}
	return updateAgentPolicy(nil, func(p *AgentPolicy) {
		p.PrimaryAgent = spec.name
	})
}

// SetDefaultAgents replaces the assigned default agent list. An empty list
// clears it. Names are validated against the known agent specs.
func SetDefaultAgents(names []string) error {
	clean := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, n := range names {
		spec, ok := findAgentSpec(n)
		if !ok {
			return unknownAgentError(n)
		}
		if !seen[spec.name] {
			seen[spec.name] = true
			clean = append(clean, spec.name)
		}
	}
	return updateAgentPolicy(nil, func(p *AgentPolicy) {
		p.Agents = clean
	})
}

// SetKeepAlive toggles the sliding session window for ask mode. When on, each
// authorized agent operation renews the session; it expires after
// SessionMinutes of inactivity. When off, the expiry set at unlock is fixed.
func SetKeepAlive(on bool) error {
	return updateAgentPolicy(nil, func(p *AgentPolicy) {
		p.KeepAlive = on
	})
}

func handleAgent() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: omaseal agent mode <open|ask|lock> [session-minutes] [--ungated]")
		fmt.Fprintln(os.Stderr, "       omaseal agent unlock")
		fmt.Fprintln(os.Stderr, "       omaseal agent lock")
		fmt.Fprintln(os.Stderr, "       omaseal agent watch  (long-running: relock on OS lock/sleep)")
		fmt.Fprintln(os.Stderr, "       omaseal agent status [--json]")
		fmt.Fprintln(os.Stderr, "       omaseal agent keepalive [on|off]  (no arg = show current)")
		fmt.Fprintf(os.Stderr, "       omaseal agent primary <%s>\n", strings.Join(canonicalAgentNames(), "|"))
		fmt.Fprintln(os.Stderr, "       omaseal agent defaults [names...]  (no names = show current)")
		os.Exit(1)
	}
	sub := os.Args[2]
	switch sub {
	case "mode":
		if len(os.Args) < 4 {
			fmt.Fprintln(os.Stderr, "error: missing mode")
			os.Exit(1)
		}
		mode := os.Args[3]
		mins := 0
		ungated := false
		for _, a := range os.Args[4:] {
			if a == "--ungated" {
				ungated = true
				continue
			}
			m, err := strconv.Atoi(a)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: invalid session minutes: %v\n", err)
				os.Exit(1)
			}
			mins = m
		}
		if ungated && mode != "ask" {
			fmt.Fprintln(os.Stderr, "error: --ungated only applies to `agent mode ask`")
			os.Exit(1)
		}
		if err := changeAgentMode(context.Background(), mode, mins, ungated); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if ungated {
			WriteLog("agent mode set to %s with allow_ungated", mode)
			fmt.Fprintln(os.Stderr, "warning: agent unlock will skip user-presence confirmation when no mechanism is available — any local process can unlock the agent session.")
		}
		WriteLog("agent mode set to %s (%dm)", mode, mins)
		ui.Done(fmt.Sprintf("Agent mode set to %s.", mode), fmt.Sprintf("agent mode is now %s", mode))
	case "unlock":
		if err := interactiveUnlock(hasFlag(os.Args, "--passphrase-stdin"), hasFlag(os.Args, "--terminal")); err != nil {
			printError("", err)
			os.Exit(1)
		}
		WriteLog("agent unlocked")
	case "lock":
		if err := LockAgent(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		WriteLog("agent locked")
	case "watch":
		if err := agentWatch(); err != nil {
			printError("", err)
			if errors.Is(err, errLockwatchUnavailable) {
				// Distinct code for "nothing to watch here" — supervisors
				// (systemd restart policies, launchd) treat a missing
				// platform mechanism differently from a crashed watch.
				os.Exit(2)
			}
			os.Exit(1)
		}
	case "status":
		if hasFlag(os.Args, "--json") {
			s, err := agentStatusJSON()
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			fmt.Println(s)
		} else {
			PrintAgentStatus()
		}
	case "keepalive", "keep-alive":
		if len(os.Args) < 4 {
			p := loadAgentPolicyOrDefault()
			if p.KeepAlive {
				fmt.Println("keep-alive: on")
			} else {
				fmt.Println("keep-alive: off")
			}
			return
		}
		var on bool
		switch strings.ToLower(os.Args[3]) {
		case "on", "true", "1", "yes":
			on = true
		case "off", "false", "0", "no":
			on = false
		default:
			fmt.Fprintf(os.Stderr, "error: invalid keepalive value %q; use on or off\n", os.Args[3])
			os.Exit(1)
		}
		if err := SetKeepAlive(on); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		WriteLog("agent keep-alive set to %v", on)
		if on {
			fmt.Println("Agent session keep-alive enabled — sessions renew on activity.")
		} else {
			fmt.Println("Agent session keep-alive disabled — unlock expiry is fixed.")
		}
	case "primary":
		if len(os.Args) < 4 {
			fmt.Fprintln(os.Stderr, "error: missing agent name")
			os.Exit(1)
		}
		if err := SetPrimaryAgent(os.Args[3]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		WriteLog("primary agent set to %s", os.Args[3])
		fmt.Printf("Primary agent set to %s.\n", os.Args[3])
	case "defaults":
		if len(os.Args) < 4 {
			p := loadAgentPolicyOrDefault()
			if len(p.Agents) == 0 {
				fmt.Println("No default agents assigned.")
			} else {
				fmt.Println(strings.Join(p.Agents, ", "))
			}
			return
		}
		names := os.Args[3:]
		if len(names) == 1 && names[0] == "--clear" {
			names = nil
		}
		if err := SetDefaultAgents(names); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		WriteLog("default agents set to %v", names)
		if len(names) == 0 {
			fmt.Println("Default agents cleared.")
		} else {
			fmt.Printf("Default agents set to %s.\n", strings.Join(names, ", "))
		}
	default:
		fmt.Fprintf(os.Stderr, "error: unknown agent subcommand %q\n", sub)
		os.Exit(1)
	}
}

// reportNativeAlreadyUnlocked handles the gate finding the store unlocked
// (by the provider or another terminal): no passphrase prompt. In ask mode the
// agent session is rewritten with the live native session's expiry so the two
// windows end together; open mode needs no agent session.
func reportNativeAlreadyUnlocked(ns *nativeStore, ask bool) error {
	fmt.Println("Native store already unlocked; no passphrase needed.")
	if !ask {
		fmt.Println("Agent mode is open; no agent session is needed.")
		return nil
	}
	sess, err := ns.readSessionHeader()
	if err != nil {
		return err
	}
	expiry := time.Unix(sess.Expires, 0).UTC()
	if err := writeSessionExpiry(expiry); err != nil {
		return err
	}
	printAgentUnlocked(expiry)
	return nil
}
