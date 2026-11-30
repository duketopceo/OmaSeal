//go:build linux

package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// driveLockwatch feeds scripted signals through lockwatchDispatch on a
// real (session-bus stand-in) conn, mirroring the svclock suspendLoop
// tests. Returns the collected onLock reasons and the loop's exit error.
func driveLockwatch(t *testing.T, signals []*dbus.Signal) ([]string, error) {
	t.Helper()
	bus := newSvcTestBus(t)
	sys := bus.connect(t)
	owner := ":1.4"
	ch := make(chan *dbus.Signal, 8)
	inhibit := -1
	var reasons []string
	done := make(chan error, 1)
	go func() {
		done <- lockwatchDispatch(context.Background(), sys, ch, &owner, &inhibit, func(k lockKind, r string) {
			reasons = append(reasons, fmt.Sprintf("%d:%s", k, r))
		})
	}()
	for _, sig := range signals {
		ch <- sig
	}
	close(ch)
	select {
	case err := <-done:
		return reasons, err
	case <-time.After(5 * time.Second):
		t.Fatal("lockwatchDispatch did not exit on channel close")
		return nil, nil
	}
}

func TestLockwatchDispatchFiresOnRealSignals(t *testing.T) {
	reasons, err := driveLockwatch(t, []*dbus.Signal{
		// A forged sender must be dropped even with a real signal name —
		// the bus stamps unique names, so the pin is ":1.4" not
		// org.freedesktop.login1.
		{Sender: ":1.666", Name: svcLogindMgr + ".PrepareForSleep", Body: []any{true}},
		{Sender: ":1.4", Name: svcLogindMgr + ".PrepareForSleep", Body: []any{true}},
		{Sender: ":1.4", Name: svcLogindSess + ".Lock"},
	})
	if err == nil || !strings.Contains(err.Error(), "channel closed") {
		t.Fatalf("channel close should surface, got %v", err)
	}
	if len(reasons) != 2 || reasons[0] != fmt.Sprintf("%d:suspend", lockKindSleep) || reasons[1] != fmt.Sprintf("%d:session lock", lockKindScreen) {
		t.Fatalf("want [suspend session lock], got %v", reasons)
	}
}

func TestLockwatchDispatchSkipsMalformed(t *testing.T) {
	reasons, _ := driveLockwatch(t, []*dbus.Signal{
		// PrepareForSleep with a malformed body must not panic or fire.
		{Sender: ":1.4", Name: svcLogindMgr + ".PrepareForSleep", Body: []any{}},
	})
	if len(reasons) != 0 {
		t.Fatalf("malformed signal fired onLock: %v", reasons)
	}
}

func TestLockwatchDispatchCtxCancel(t *testing.T) {
	bus := newSvcTestBus(t)
	sys := bus.connect(t)
	ch := make(chan *dbus.Signal, 8)
	inhibit := -1
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- lockwatchDispatch(ctx, sys, ch, new(string), &inhibit, func(lockKind, string) {})
	}()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("clean ctx cancel should return nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("lockwatchDispatch did not return after ctx cancel")
	}
}
