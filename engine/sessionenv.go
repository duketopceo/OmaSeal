package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Session environment recovery. A shell that did not come from the desktop
// login (SSH, a cron job, a service with a bare environment) often lacks
// XDG_RUNTIME_DIR and DBUS_SESSION_BUS_ADDRESS. Without them the engine
// looks for unlock sessions in the wrong directory and cannot reach the
// session bus, so a store the owner already unlocked reads as `locked`.
//
// recoverSessionEnv runs once at startup and fills each variable from the
// user's login session when it is missing and the login session's path is
// provably ours (exists, owned by this uid, not a symlink, not writable by
// others). Setting the process environment fixes every consumer at once:
// agentRuntimeDir, svcConnect, godbus's session bus, and child processes.

// Sources recorded per variable.
const (
	sessionEnvFromEnv       = "env"
	sessionEnvFallback      = "login-session fallback"
	sessionEnvUnreachable   = "unreachable"
	sessionEnvNotApplicable = "not applicable"
)

// sessionEnvState is what recoverSessionEnv found. The zero value (empty
// sources) means recovery never ran, as in tests — treated as reachable.
type sessionEnvState struct {
	runtimeDir string // source for XDG_RUNTIME_DIR
	bus        string // source for DBUS_SESSION_BUS_ADDRESS
}

var sessionEnv sessionEnvState

// Seams for tests: the login runtime base and the uid.
var (
	loginRuntimeBase = "/run/user"
	sessionEnvUID    = os.Getuid
	sessionEnvGOOS   = runtime.GOOS
)

// recoverSessionEnv fills XDG_RUNTIME_DIR and DBUS_SESSION_BUS_ADDRESS from
// the login session when they are unset, and records where each came from.
// It never overwrites a variable that is already set.
func recoverSessionEnv() sessionEnvState {
	var st sessionEnvState
	uid := sessionEnvUID()

	switch {
	case os.Getenv("XDG_RUNTIME_DIR") != "":
		st.runtimeDir = sessionEnvFromEnv
	case sessionEnvGOOS != "linux":
		// No logind runtime dir convention: the /tmp fallback is normal.
		st.runtimeDir = sessionEnvNotApplicable
	default:
		dir := filepath.Join(loginRuntimeBase, fmt.Sprint(uid))
		switch {
		case ownedDir(dir, uid):
			_ = os.Setenv("XDG_RUNTIME_DIR", dir)
			st.runtimeDir = sessionEnvFallback
		case pathExists(loginRuntimeBase):
			// logind is present but this user's runtime dir is missing or
			// not provably ours: the login session cannot be reached.
			st.runtimeDir = sessionEnvUnreachable
		default:
			// No logind at all (non-systemd host): the /tmp fallback is the
			// only runtime dir there is, not a missed session.
			st.runtimeDir = sessionEnvNotApplicable
		}
	}

	switch {
	case os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "":
		st.bus = sessionEnvFromEnv
	case sessionEnvGOOS != "linux":
		// No login-session bus convention off Linux.
		st.bus = sessionEnvNotApplicable
	case os.Getenv("XDG_RUNTIME_DIR") == "":
		st.bus = sessionEnvUnreachable
	default:
		sock := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "bus")
		if ownedSocket(sock, uid) {
			_ = os.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+sock)
			st.bus = sessionEnvFallback
		} else {
			st.bus = sessionEnvUnreachable
		}
	}
	return st
}

// runtimeDirUnreachable reports that the login session's runtime dir could
// not be found, so unlock state seeded by the desktop is invisible here.
func runtimeDirUnreachable() bool {
	return sessionEnv.runtimeDir == sessionEnvUnreachable
}

// busUnreachable reports that no session bus address could be found.
func busUnreachable() bool {
	return sessionEnv.bus == sessionEnvUnreachable
}

// sessionUnreachableHint is the shared recovery text for session_unreachable.
const sessionUnreachableHint = "run from the desktop session, or export XDG_RUNTIME_DIR=/run/user/$(id -u)"

var (
	errRuntimeDirUnreachable = errors.New("login session runtime dir is not reachable from this shell (XDG_RUNTIME_DIR unset), so an unlock done in the desktop session is not visible here")
	errBusUnreachable        = errors.New("no session bus is reachable from this shell (DBUS_SESSION_BUS_ADDRESS unset and no login-session bus)")
)

func newSessionUnreachable(cause error) error {
	return newError("session_unreachable", sessionUnreachableHint, cause)
}

// lockedOrUnreachable is the error for a locked native store: when the login
// session's runtime dir was not reachable, the store may well be unlocked
// in the desktop session, so say that instead of `locked`.
func lockedOrUnreachable() error {
	if runtimeDirUnreachable() {
		return newSessionUnreachable(errRuntimeDirUnreachable)
	}
	return newError("locked", "omaseal agent unlock (or run omaseal get in a terminal)", errNativeLocked)
}

// unauthorizedOrUnreachable is the ask-mode refusal: an agent session the
// desktop opened is invisible from an unreachable runtime dir, so asking the
// owner to unlock again would misdirect them.
func unauthorizedOrUnreachable(err error) error {
	if runtimeDirUnreachable() {
		return newSessionUnreachable(errRuntimeDirUnreachable)
	}
	return newError("agent_unauthorized", "omaseal agent unlock", err)
}

func pathExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// ownedDir reports whether p is a real directory (no symlink) owned by uid
// and not writable by group or others.
func ownedDir(p string, uid int) bool {
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() {
		return false
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return false
	}
	return ownerIs(fi, uid)
}

// ownedSocket reports whether p is a unix socket (no symlink) owned by uid.
func ownedSocket(p string, uid int) bool {
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	return ownerIs(fi, uid)
}

// checkSessionEnv is the doctor row for where the runtime dir and session
// bus came from. Unreachable is a warning: a headless host may have neither.
func checkSessionEnv() checkResult {
	msg := fmt.Sprintf("runtime dir: %s; session bus: %s", describeSource(sessionEnv.runtimeDir), describeSource(sessionEnv.bus))
	ok := !runtimeDirUnreachable() && !busUnreachable()
	if !ok {
		msg += " — " + sessionUnreachableHint
	}
	return checkResult{name: "session-env", ok: ok, optional: true, message: msg}
}

func describeSource(s string) string {
	if s == "" {
		return sessionEnvFromEnv
	}
	return s
}
