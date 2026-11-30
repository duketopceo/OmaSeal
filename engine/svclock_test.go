package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/godbus/dbus/v5"
)

// armTestUnlock puts the daemon fixture in the unlocked state a real
// prompt unlock produces: in-memory identity plus a seeded tmpfs session.
func armTestUnlock(t *testing.T, d *svcDaemon) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.store.identity.Store(id)
	if err := d.store.seedSession(d.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

// sessionFilesPresent reports whether both halves of the daemon store's
// tmpfs session exist.
func sessionFilesPresent(d *svcDaemon) bool {
	for _, n := range []string{nativeSessJSONFile, nativeSessAgeFile} {
		if _, err := os.Stat(filepath.Join(d.store.runtimeDir, n)); err != nil {
			return false
		}
	}
	return true
}

// sessionFilesGone reports whether the daemon store's tmpfs session is wiped.
func sessionFilesGone(d *svcDaemon) bool {
	for _, n := range []string{nativeSessJSONFile, nativeSessAgeFile} {
		if _, err := os.Stat(filepath.Join(d.store.runtimeDir, n)); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func TestSvcRelockForSuspendLocksVault(t *testing.T) {
	bus := newSvcTestBus(t)
	d := newSvcTestDaemon(t, bus)
	armTestUnlock(t, d)

	d.relockForSuspend("suspend")

	if d.store.identity.Load() != nil {
		t.Fatal("suspend relock left identity in memory")
	}
	if !sessionFilesGone(d) {
		t.Fatal("suspend relock left session files")
	}
}

func TestSvcRelockForSuspendNoopWhenLocked(t *testing.T) {
	bus := newSvcTestBus(t)
	d := newSvcTestDaemon(t, bus)

	// Never unlocked: the path must return silently — no log noise, no
	// state churn — and must not panic.
	d.relockForSuspend("suspend")

	if d.store.identity.Load() != nil || !sessionFilesGone(d) {
		t.Fatal("locked daemon gained state from a no-op relock")
	}
}

func TestSvcWatchLogindNoSystemBus(t *testing.T) {
	bus := newSvcTestBus(t)
	d := newSvcTestDaemon(t, bus)
	old := svcSystemBus
	svcSystemBus = func() (*dbus.Conn, error) {
		return nil, errors.New("no system bus in test")
	}
	t.Cleanup(func() { svcSystemBus = old })

	// Missing logind/system-bus disables the watch and logs — it must
	// never take serving down with it.
	d.watchLogind()

	// The daemon is untouched: an armed unlock still reads armed.
	armTestUnlock(t, d)
	if d.store.identity.Load() == nil {
		t.Fatal("watch setup failure mutated daemon state")
	}
}

// TestSvcSuspendSignalRelocks drives the dispatch path itself: a
// PrepareForSleep(true) signal through suspendLoop must relock the vault.
// The session-bus conn stands in for the system conn — the loop only reads
// the channel and closes the conn on teardown.
func TestSvcSuspendSignalRelocks(t *testing.T) {
	bus := newSvcTestBus(t)
	d := newSvcTestDaemon(t, bus)
	armTestUnlock(t, d)

	sys := bus.connect(t)
	ch := make(chan *dbus.Signal, 8)
	done := make(chan struct{})
	owner := ":1.4"
	go func() {
		d.suspendLoop(sys, ch, -1, &owner)
		close(done)
	}()
	ch <- &dbus.Signal{
		Sender: ":1.4",
		Name:   svcLogindMgr + ".PrepareForSleep",
		Body:   []any{true},
	}
	close(ch)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("suspendLoop did not exit on channel close")
	}

	if d.store.identity.Load() != nil || !sessionFilesGone(d) {
		t.Fatal("PrepareForSleep did not lock the vault")
	}
}

// TestSvcSuspendLoopSenderAndMember covers dispatch: a signal from a
// non-logind sender is ignored even when the name matches, and a real
// Session.Lock from logind relocks.
func TestSvcSuspendLoopSenderAndMember(t *testing.T) {
	// The Session.Lock relock reads keep_unlocked_on_screen_lock from the
	// user config; isolate it so a developer's own setting cannot flip this.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	bus := newSvcTestBus(t)
	d := newSvcTestDaemon(t, bus)
	armTestUnlock(t, d)

	sys := bus.connect(t)
	ch := make(chan *dbus.Signal, 8)
	done := make(chan struct{})
	owner := ":1.4"
	go func() {
		d.suspendLoop(sys, ch, -1, &owner)
		close(done)
	}()

	// Forged sender, real signal name — must be ignored. Give the loop a
	// beat to consume it before asserting the vault is still armed.
	ch <- &dbus.Signal{Sender: ":1.666", Name: svcLogindMgr + ".PrepareForSleep", Body: []any{true}}
	time.Sleep(150 * time.Millisecond)
	if d.store.identity.Load() == nil || !sessionFilesPresent(d) {
		t.Fatal("forged-sender signal relocked the vault")
	}
	// Real logind Session.Lock — must relock.
	ch <- &dbus.Signal{Sender: ":1.4", Name: svcLogindSess + ".Lock"}
	// Malformed PrepareForSleep body — must not panic.
	ch <- &dbus.Signal{Sender: ":1.4", Name: svcLogindMgr + ".PrepareForSleep", Body: []any{}}
	close(ch)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("suspendLoop did not exit on channel close")
	}
	if d.store.identity.Load() != nil || !sessionFilesGone(d) {
		t.Fatal("Session.Lock did not relock the vault")
	}
}

// driveSuspendLoop feeds signals through suspendLoop and waits for exit.
func driveSuspendLoop(t *testing.T, d *svcDaemon, bus *svcTestBus, sigs ...*dbus.Signal) {
	t.Helper()
	sys := bus.connect(t)
	ch := make(chan *dbus.Signal, 8)
	done := make(chan struct{})
	owner := ":1.4"
	go func() {
		d.suspendLoop(sys, ch, -1, &owner)
		close(done)
	}()
	for _, s := range sigs {
		ch <- s
	}
	close(ch)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("suspendLoop did not exit on channel close")
	}
}

// With keep_unlocked_on_screen_lock set, the daemon's Session.Lock branch
// must not relock; PrepareForSleep(true) still does.
func TestSvcSessionLockKeepsUnlockedWhenOptedIn(t *testing.T) {
	bus := newSvcTestBus(t)
	d := newSvcTestDaemon(t, bus)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := saveConfig(omasealConfig{Backend: "native", KeepUnlockedOnScreenLock: true}); err != nil {
		t.Fatal(err)
	}
	armTestUnlock(t, d)
	driveSuspendLoop(t, d, bus, &dbus.Signal{Sender: ":1.4", Name: svcLogindSess + ".Lock"})
	if d.store.identity.Load() == nil || !sessionFilesPresent(d) {
		t.Fatal("Session.Lock relocked despite keep_unlocked_on_screen_lock")
	}

	driveSuspendLoop(t, d, bus, &dbus.Signal{Sender: ":1.4", Name: svcLogindMgr + ".PrepareForSleep", Body: []any{true}})
	if d.store.identity.Load() != nil || !sessionFilesGone(d) {
		t.Fatal("PrepareForSleep(true) must still relock with the setting on")
	}
}

func TestSvcUnitStateParsing(t *testing.T) {
	old := svcSystemctl
	svcSystemctl = func(args ...string) ([]byte, error) {
		if strings.Join(args, " ") != "--user show omaseal-provider.service -p ActiveState -p SubState -p Result -p NRestarts -p ExecMainStatus -p LoadState" {
			return nil, fmt.Errorf("unexpected systemctl args: %v", args)
		}
		return []byte("ActiveState=failed\nSubState=failed\nResult=exit-code\nNRestarts=4\nExecMainStatus=1\nLoadState=loaded\n"), nil
	}
	t.Cleanup(func() { svcSystemctl = old })

	unit := svcUnitState()
	if unit == nil {
		t.Fatal("loaded unit state must parse")
	}
	for k, want := range map[string]string{
		"ActiveState":    "failed",
		"Result":         "exit-code",
		"NRestarts":      "4",
		"ExecMainStatus": "1",
	} {
		if unit[k] != want {
			t.Errorf("%s = %q, want %q", k, unit[k], want)
		}
	}
}

func TestSvcUnitStateNotFound(t *testing.T) {
	old := svcSystemctl
	svcSystemctl = func(args ...string) ([]byte, error) {
		return []byte("LoadState=not-found\n"), nil
	}
	t.Cleanup(func() { svcSystemctl = old })
	if unit := svcUnitState(); unit != nil {
		t.Fatalf("not-found unit must report nil, got %v", unit)
	}
}

func TestSvcUnitStateNoSystemd(t *testing.T) {
	old := svcSystemctl
	svcSystemctl = func(args ...string) ([]byte, error) {
		return nil, fmt.Errorf("systemctl: command not found")
	}
	t.Cleanup(func() { svcSystemctl = old })
	if unit := svcUnitState(); unit != nil {
		t.Fatalf("systemctl failure must report nil, got %v", unit)
	}
}

func TestSvcPrintUnitStateFailedShowsExit(t *testing.T) {
	// The failed/result path is the "dead with provenance" case — it must
	// name the exit reason, not just "failed".
	unit := map[string]string{
		"ActiveState": "failed",
		"Result":      "exit-code",
		"NRestarts":   "3",
	}
	out := captureStdout(t, func() { svcPrintUnitState(unit, false) })
	for _, want := range []string{"failed", "exit-code", "3"} {
		if !strings.Contains(out, want) {
			t.Errorf("failed-state output missing %q: %q", want, out)
		}
	}
}

func TestSvcPrintUnitStateNoRecordHintsActivation(t *testing.T) {
	out := captureStdout(t, func() { svcPrintUnitState(nil, false) })
	if !strings.Contains(out, "activation") {
		t.Errorf("nil-unit unowned output should hint lazy respawn: %q", out)
	}
}
