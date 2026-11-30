package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// Lock watch (U1): `omaseal agent watch` is a long-running supervisor
// command that drops every session the moment the machine locks or
// sleeps — the Apple-Keychain boundary a wall-clock session can't see.
// The timer still applies; the watch adds the OS's own lock edge on top.
//
// One sink, per-platform source: every platform's watchLockEvents funnels
// events into lockAllSessions, the same wipe `agent lock` performs —
// native session, agent session, and the unlock-epoch marker — plus the
// open→ask policy demote so a lock event can't leave mode open ungated.
//
// Availability contract: a platform with no mechanism returns
// errLockwatchUnavailable and the command exits nonzero — a supervising
// unit reports a failed service rather than a watcher that looks alive
// but sees nothing. Headless/no-session hosts (an always-on server with
// no logind session, no screen to lock) degrade exactly this way; their
// timer expiry remains the boundary, which is the intended posture for
// an unattended box.

var errLockwatchUnavailable = errors.New("no lock-watch mechanism on this platform")

// lockKind classifies a lock event so the keep_unlocked_on_screen_lock
// opt-in can skip a screen lock while sleep always relocks.
type lockKind int

const (
	lockKindScreen lockKind = iota // screen lock (Session.Lock, macOS "lock")
	lockKindSleep                  // suspend/sleep imminent
)

// skipRelockOnScreenLock reports whether the owner opted to keep sessions
// across a screen lock. Read at event time; a load error means the safe
// default (relock). Shared by the CLI watcher and the provider daemon.
func skipRelockOnScreenLock() bool {
	cfg, err := loadConfig()
	return err == nil && cfg.KeepUnlockedOnScreenLock
}

// lockwatchSink is the shared event sink: wipe everything, except a screen
// lock the owner opted to ride out.
func lockwatchSink(kind lockKind, reason string) {
	if kind == lockKindScreen && skipRelockOnScreenLock() {
		WriteLog("lockwatch: screen lock — kept unlocked (keep_unlocked_on_screen_lock)")
		return
	}
	if err := lockAllSessions(); err != nil {
		WriteLog("lockwatch: relock on %s failed: %v", reason, err)
		return
	}
	WriteLog("lockwatch: %s — sessions locked", reason)
}

// agentWatch blocks until the context ends or the platform watcher dies,
// relocking sessions on each lock/sleep event. Errors surface to the
// caller (and a supervisor's logs); successes are silent except WriteLog.
// The error preserves errLockwatchUnavailable so the caller can exit with
// a distinct code for "nothing to watch on this platform".
func agentWatch() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := watchLockEvents(ctx, lockwatchSink); err != nil {
		return fmt.Errorf("agent watch: %w", err)
	}
	return nil
}
