//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// Linux lock watch: subscribe to logind on the system bus — the same
// mechanism svclock.go's provider-daemon watch uses, but for the
// CLI-seeded session path. Two observed events:
//
//	Manager.PrepareForSleep(true)  — suspend imminent; onLock fires, then
//	  the delay inhibitor releases so logind may proceed.
//	Manager.PrepareForSleep(false) — resumed; re-arm the inhibitor.
//	Session.Lock                   — `loginctl lock-session` on our own
//	  session object, when one resolves.
//
// The sleep delay inhibitor (shared svcSleepInhibit) asks logind to hold
// the suspend until our fd closes, so the relock completes before the
// kernel sleeps. A refused inhibit degrades to a logged best-effort
// relock that races the suspend ramp — still better than missing it.
// Unlike the daemon's watch, an unusable bus is fatal here (R4): there is
// no serve loop to fall back on, only a promise that would never fire.
func watchLockEvents(ctx context.Context, onLock func(kind lockKind, reason string)) error {
	sys, err := svcSystemBus()
	if err != nil {
		return fmt.Errorf("%w: no system bus (%v)", errLockwatchUnavailable, err)
	}
	// Every setup call gets its own bounded ctx — a call that stalls eats
	// only its own budget, never the next call's.
	bounded := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(ctx, 5*time.Second)
	}
	obj := sys.Object(svcLogindName, svcLogindPath)

	callCtx, cancel := bounded()
	err = sys.AddMatchSignalContext(callCtx,
		dbus.WithMatchSender(svcLogindName),
		dbus.WithMatchInterface(svcLogindMgr),
		dbus.WithMatchMember("PrepareForSleep"))
	cancel()
	if err != nil {
		return fmt.Errorf("suspend match failed: %w", err)
	}

	// The bus stamps SENDER with the sender's unique name (":1.N"), never
	// the well-known name — pin deliveries to logind's resolved owner or
	// every signal is dropped (fprintd.go does the same lookup). A
	// logind with no owner means no mechanism — unavailable, exit 2.
	var logindOwner string
	callCtx, cancel = bounded()
	err = sys.BusObject().CallWithContext(callCtx, "org.freedesktop.DBus.GetNameOwner", 0, svcLogindName).Store(&logindOwner)
	cancel()
	if err != nil {
		return fmt.Errorf("%w: logind owner lookup (%v)", errLockwatchUnavailable, err)
	}

	// Track logind's owner — a logind reconnect changes its unique name,
	// and a stale pin would reject every later signal silently.
	callCtx, cancel = bounded()
	err = sys.AddMatchSignalContext(callCtx,
		dbus.WithMatchSender("org.freedesktop.DBus"),
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"),
		dbus.WithMatchArg(0, svcLogindName))
	cancel()
	if err != nil {
		WriteLog("lockwatch: owner-change match failed — a logind reconnect would stale the pin (%v)", err)
	}

	// Session.Lock rides a per-session object path. A watcher running
	// under a systemd --user unit has no logind session of its own, so
	// fall back to matching Lock on every session path — over-locking a
	// second user's session only relocks our vault, fail-safe.
	var lockMatch []dbus.MatchOption
	var sessPath dbus.ObjectPath
	callCtx, cancel = bounded()
	sessErr := obj.CallWithContext(callCtx, svcLogindMgr+".GetSessionByPID", 0, uint32(os.Getpid())).Store(&sessPath)
	cancel()
	if sessErr == nil {
		lockMatch = append(lockMatch, dbus.WithMatchObjectPath(sessPath))
	} else {
		WriteLog("lockwatch: no logind session for pid %d — matching Lock on all session paths (%v)", os.Getpid(), sessErr)
	}
	lockMatch = append(lockMatch,
		dbus.WithMatchSender(svcLogindName),
		dbus.WithMatchInterface(svcLogindSess),
		dbus.WithMatchMember("Lock"))
	callCtx, cancel = bounded()
	err = sys.AddMatchSignalContext(callCtx, lockMatch...)
	cancel()
	if err != nil {
		// A promised Lock watch that never installed is worse than a
		// clear startup failure — fail rather than run half-covered.
		return fmt.Errorf("session-lock match failed: %w", err)
	}

	callCtx, cancel = bounded()
	inhibit := svcSleepInhibit(callCtx, sys)
	cancel()
	if inhibit < 0 {
		WriteLog("lockwatch: sleep inhibitor refused — relock races suspend")
	}
	// A still-armed inhibitor fd would delay every future suspend — release
	// it on any exit. Reads the final value, so the mid-loop release in
	// PrepareForSleep(true) (inhibit = -1) skips correctly.
	defer func() {
		if inhibit >= 0 {
			_ = unix.Close(inhibit)
		}
	}()

	ch := make(chan *dbus.Signal, 8)
	sys.Signal(ch)
	defer sys.RemoveSignal(ch)
	WriteLog("lockwatch: suspend/session-lock watch armed")

	return lockwatchDispatch(ctx, sys, ch, &logindOwner, &inhibit, onLock)
}

// lockwatchDispatch consumes logind signals until ctx or the channel
// dies. The inhibit fd and the logind owner pin are shared via pointers:
// the mid-loop release/re-arm updates what the defer sees, and a
// NameOwnerChanged signal refreshes the pin when logind reconnects.
func lockwatchDispatch(ctx context.Context, sys *dbus.Conn, ch chan *dbus.Signal, owner *string, inhibit *int, onLock func(kind lockKind, reason string)) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case sig, ok := <-ch:
			if !ok {
				return errors.New("system bus signal channel closed")
			}
			// logind reconnects (systemd updates) change its unique
			// name — refresh the pin instead of going deaf.
			if sig.Sender == "org.freedesktop.DBus" && sig.Name == "org.freedesktop.DBus.NameOwnerChanged" {
				if len(sig.Body) == 3 && sig.Body[0] == svcLogindName {
					if newOwner, ok := sig.Body[2].(string); ok && newOwner != "" {
						*owner = newOwner
						WriteLog("lockwatch: logind owner changed — pin updated to %s", newOwner)
					}
				}
				continue
			}
			// Only logind may send these — the shared system conn can
			// carry other matches' signals.
			if sig.Sender != *owner {
				continue
			}
			switch sig.Name {
			case svcLogindMgr + ".PrepareForSleep":
				if len(sig.Body) != 1 {
					continue
				}
				sleeping, _ := sig.Body[0].(bool)
				if sleeping {
					onLock(lockKindSleep, "suspend")
					if *inhibit >= 0 {
						_ = unix.Close(*inhibit)
						*inhibit = -1
					}
				} else if *inhibit < 0 {
					// Re-arm for the next sleep cycle — bounded like setup.
					armCtx, armCancel := context.WithTimeout(ctx, 5*time.Second)
					*inhibit = svcSleepInhibit(armCtx, sys)
					armCancel()
				}
			case svcLogindSess + ".Lock":
				onLock(lockKindScreen, "session lock")
			}
		}
	}
}
