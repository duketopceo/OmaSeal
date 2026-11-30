package main

import (
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// withSessionEnv sets the recorded session-env state for one test.
func withSessionEnv(t *testing.T, st sessionEnvState) {
	t.Helper()
	old := sessionEnv
	sessionEnv = st
	t.Cleanup(func() { sessionEnv = old })
}

var unreachableEnv = sessionEnvState{runtimeDir: sessionEnvUnreachable, bus: sessionEnvUnreachable}

// lockedNativeStore returns an initialized native store with no identity in
// memory, no live session, and no prompt — the agent/headless read path.
func lockedNativeStore(t *testing.T) *nativeStore {
	t.Helper()
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	if err := s.Set("svc", "k", "v"); err != nil {
		t.Fatal(err)
	}
	s.identity.Store(nil)
	s.prompt = nil
	if err := os.RemoveAll(s.runtimeDir); err != nil {
		t.Fatal(err)
	}
	s.runtimeDir = t.TempDir()
	return s
}

func TestNativeLockedFromUnreachableSessionSaysSo(t *testing.T) {
	s := lockedNativeStore(t)
	withSessionEnv(t, unreachableEnv)
	_, err := s.Get("svc", "k")
	if code := codeFromError(err); code != "session_unreachable" {
		t.Fatalf("code = %q (%v), want session_unreachable", code, err)
	}
	if !strings.Contains(err.Error(), "runtime dir") {
		t.Fatalf("message should name the runtime dir: %v", err)
	}
}

func TestNativeLockedWithReachableSessionStaysLocked(t *testing.T) {
	s := lockedNativeStore(t)
	for _, st := range []sessionEnvState{
		{},
		{runtimeDir: sessionEnvFromEnv, bus: sessionEnvFromEnv},
		{runtimeDir: sessionEnvFallback, bus: sessionEnvUnreachable},
		{runtimeDir: sessionEnvNotApplicable, bus: sessionEnvUnreachable},
	} {
		withSessionEnv(t, st)
		if _, err := s.Get("svc", "k"); codeFromError(err) != "locked" {
			t.Fatalf("state %+v: code = %q, want locked", st, codeFromError(err))
		}
	}
}

func TestNativeLiveIdentityWinsOverUnreachableState(t *testing.T) {
	s, _ := nativeTestStore(t)
	initNative(t, s, "test-pass")
	if err := s.Set("svc", "k", "v"); err != nil {
		t.Fatal(err)
	}
	withSessionEnv(t, unreachableEnv)
	if v, err := s.Get("svc", "k"); err != nil || v != "v" {
		t.Fatalf("unlocked store must still read: %q, %v", v, err)
	}
}

func TestAskModeGateFromUnreachableSessionSaysSo(t *testing.T) {
	setupAgentEnv(t)
	askPolicy(t, false)
	withSessionEnv(t, unreachableEnv)
	if code := codeFromError(CheckAgentOperation("get")); code != "session_unreachable" {
		t.Fatalf("code = %q, want session_unreachable", code)
	}
	withSessionEnv(t, sessionEnvState{runtimeDir: sessionEnvFromEnv, bus: sessionEnvFromEnv})
	if code := codeFromError(CheckAgentOperation("get")); code != "agent_unauthorized" {
		t.Fatalf("reachable: code = %q, want agent_unauthorized", code)
	}
}

func TestMCPAskFromUnreachableSessionSaysSo(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "ask", false)
	_ = ms.set("svc", "acct", "sekrit")
	withSessionEnv(t, unreachableEnv)
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
	if !isErr || !strings.Contains(txt, "session_unreachable") {
		t.Fatalf("ask mode, unreachable session: %q", txt)
	}
}

func TestMCPManifestAskFromUnreachableSessionSaysSo(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "ASK api/*\n")
	_ = ms.set("api", "key", "sekrit")
	withSessionEnv(t, unreachableEnv)
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "api", "account": "key"}))
	if !isErr || !strings.Contains(txt, "session_unreachable") {
		t.Fatalf("manifest ASK, unreachable session: %q", txt)
	}
}

func TestNotifyIgnoresSessionUnreachable(t *testing.T) {
	calls := setupNotifyEnv(t)
	writeNotifyConfig(t, `{"backend":"native","notify_locked_cmd":"echo fired"}`)
	_ = newError("session_unreachable", "help", errNotifyTest)
	if got := atomic.LoadInt64(calls); got != 0 {
		t.Fatalf("session_unreachable must not fire the locked hook, got %d", got)
	}
}

func TestSvcErrMapsSessionUnreachableToFailed(t *testing.T) {
	derr := svcErrFrom(newError("session_unreachable", "help", errors.New("x")))
	if derr == nil || derr.Name != svcErrNameFailed {
		t.Fatalf("got %v, want %s", derr, svcErrNameFailed)
	}
}

func TestKeyringConnectNoBusIsSessionUnreachable(t *testing.T) {
	withSessionEnv(t, unreachableEnv)
	err := keyringConnectError(errors.New("dbus: DBUS_SESSION_BUS_ADDRESS not set"))
	if code := codeFromError(err); code != "session_unreachable" {
		t.Fatalf("code = %q, want session_unreachable", code)
	}
	// Other keyring errors keep their own codes even with no bus.
	if code := codeFromError(keyringError(errors.New("boom"))); code != "keyring_unavailable" {
		t.Fatalf("generic keyring error: code = %q, want keyring_unavailable", code)
	}
	withSessionEnv(t, sessionEnvState{runtimeDir: sessionEnvFromEnv, bus: sessionEnvFromEnv})
	if code := codeFromError(keyringConnectError(errors.New("boom"))); code != "keyring_unavailable" {
		t.Fatalf("reachable bus: code = %q, want keyring_unavailable", code)
	}
}
