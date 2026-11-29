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
func watchLockEvents(ctx context.Context, onLock func(reason string)) error {
	sys, err := svcSystemBus()
	if err != nil {
		return fmt.Errorf("%w: no system bus (%v)", errLockwatchUnavailable, err)
	}
	setupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	obj := sys.Object(svcLogindName, svcLogindPath)

	if err := sys.AddMatchSignalContext(setupCtx,
		dbus.WithMatchSender(svcLogindName),
		dbus.WithMatchInterface(svcLogindMgr),
		dbus.WithMatchMember("PrepareForSleep")); err != nil {
		return fmt.Errorf("suspend match failed: %w", err)
	}

	// Session.Lock needs our own session object path — a watcher started
	// outside a logind session (cron, some autostart paths) can't resolve
	// one; sleep coverage still applies.
	var sessPath dbus.ObjectPath
	if err := obj.CallWithContext(setupCtx, svcLogindMgr+".GetSessionByPID", 0, uint32(os.Getpid())).Store(&sessPath); err == nil {
		if err := sys.AddMatchSignalContext(setupCtx,
			dbus.WithMatchSender(svcLogindName),
			dbus.WithMatchInterface(svcLogindSess),
			dbus.WithMatchMember("Lock"),
			dbus.WithMatchObjectPath(sessPath)); err != nil {
			WriteLog("lockwatch: session-lock match failed (%v)", err)
		}
	} else {
		WriteLog("lockwatch: no logind session for pid %d — session Lock not watched (%v)", os.Getpid(), err)
	}

	inhibit := svcSleepInhibit(setupCtx, sys)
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

	for {
		select {
		case <-ctx.Done():
			return nil
		case sig, ok := <-ch:
			if !ok {
				return errors.New("system bus signal channel closed")
			}
			// Only logind may send these — the shared system conn can
			// carry other matches' signals.
			if sig.Sender != svcLogindName {
				continue
			}
			switch sig.Name {
			case svcLogindMgr + ".PrepareForSleep":
				if len(sig.Body) != 1 {
					continue
				}
				sleeping, _ := sig.Body[0].(bool)
				if sleeping {
					onLock("suspend")
					if inhibit >= 0 {
						_ = unix.Close(inhibit)
						inhibit = -1
					}
				} else if inhibit < 0 {
					// Re-arm for the next sleep cycle — bounded like setup.
					armCtx, armCancel := context.WithTimeout(ctx, 5*time.Second)
					inhibit = svcSleepInhibit(armCtx, sys)
					armCancel()
				}
			case svcLogindSess + ".Lock":
				onLock("session lock")
			}
		}
	}
}
