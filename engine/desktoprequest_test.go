package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func desktopFixture(t *testing.T) (*winClock, *nativeStore, *atomic.Int32) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	resetLogForTest(t)
	clk, ns := windowEnv(t, false)
	stdinIsTTY = func() bool { return false }
	if err := saveAgentPolicy(AgentPolicy{Mode: "ask", SessionMinutes: 960, PromptRoute: "desktop"}); err != nil {
		t.Fatal(err)
	}
	old, pass, notice := askDesktop, askVault, sendHerdr
	t.Cleanup(func() { askDesktop, askVault, sendHerdr = old, pass, notice })
	calls := new(atomic.Int32)
	askDesktop = func(context.Context, AgentPolicy, bool) error { calls.Add(1); return nil }
	askVault = func(context.Context) (string, error) { return "win-pass", nil }
	sendHerdr = func(context.Context) error { return errors.New("no Herdr in fixture") }
	return clk, ns, calls
}

func TestDesktopRefusesDeniedBeforePrompt(t *testing.T) {
	_, _, calls := desktopFixture(t)
	writeManifest(t, os.Getenv("XDG_CONFIG_HOME"), "DENY svc/*\n")
	for _, tool := range []string{"omaseal_resolve", "omaseal_get"} {
		failed, _ := mcpIsError(t, mcpCall(tool, map[string]any{"service": "svc", "account": "acct"}))
		if !failed || calls.Load() != 0 {
			t.Fatal("denied read prompted")
		}
	}
}

func TestDesktopReadResumes(t *testing.T) {
	clk, ns, calls := desktopFixture(t)
	for range 2 {
		failed, body := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
		if failed || !strings.Contains(body, "seed") {
			t.Fatalf("read did not resume: %s", body)
		}
	}
	if calls.Load() != 1 || requestPending() {
		t.Fatal("expected one completed request")
	}
	assertOneWindow(t, ns, clk.t.Add(16*time.Hour))
	clk.t = clk.t.Add(31 * time.Minute)
	if !sessionReady() {
		t.Fatal("fixed session timed out at idle limit")
	}
	clk.t = clk.t.Add(929 * time.Minute)
	if sessionReady() {
		t.Fatal("session past cap")
	}
}

func TestDesktopDenialAndPolicy(t *testing.T) {
	_, _, calls := desktopFixture(t)
	for _, op := range []string{"set", "delete", "list", "test", "test_all"} {
		if checkPromptedOperation(op) == nil {
			t.Fatal(op)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("prompted for non-read")
	}
	askVault = func(context.Context) (string, error) { return "", errPromptCancelled }
	for range 2 {
		if checkPromptedOperation("get") == nil {
			t.Fatal("cancel allowed")
		}
	}
	if sessionReady() || calls.Load() != 1 {
		t.Fatal("denial not respected")
	}
}

func TestDesktopLockDuringPrompt(t *testing.T) {
	_, ns, _ := desktopFixture(t)
	askVault = func(context.Context) (string, error) { return "win-pass", lockAllSessions() }
	if checkPromptedOperation("get") == nil || sessionReady() || ns.sessionLive() {
		t.Fatal("late result reversed lock")
	}
}

func TestDesktopHerdrPrivateTerminalWins(t *testing.T) {
	desktopFixture(t)
	p := loadAgentPolicyOrDefault()
	p.PromptRoute = "herdr"
	if err := saveAgentPolicy(p); err != nil {
		t.Fatal(err)
	}
	sent := false
	sendHerdr = func(context.Context) error { sent = true; return nil }
	askDesktop = func(ctx context.Context, _ AgentPolicy, _ bool) error {
		if !requestPending() || sessionReady() {
			t.Fatal("notification is not authorization")
		}
		old := readPassphraseTTY
		defer func() { readPassphraseTTY = old; stdinIsTTY = func() bool { return false } }()
		stdinIsTTY = func() bool { return true }
		readPassphraseTTY = func(string) (string, error) { return "win-pass", nil }
		if err := interactiveUnlock(false, true); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
			t.Fatal("stale prompt")
			return nil
		}
	}
	if err := checkPromptedOperation("get"); err != nil || !sent || !sessionReady() {
		t.Fatalf("remote completion: %v", err)
	}
}

func TestDesktopInlineAndPrivateTTY(t *testing.T) {
	_, _, calls := desktopFixture(t)
	if interactiveUnlock(false, true) == nil || interactiveUnlock(true, true) == nil {
		t.Fatal("unsafe terminal input accepted")
	}
	stdinIsTTY = func() bool { return true }
	if err := interactiveUnlock(false, false); err != nil || calls.Load() != 1 {
		t.Fatalf("inline command: %v, dialogs=%d", err, calls.Load())
	}
}

func TestDesktopStatusContract(t *testing.T) {
	r := runBinary(t, "", "status", "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"max_unlock_hours":16`) || !strings.Contains(r.stdout, `"prompt_route":"manual"`) {
		t.Fatal(r.stdout)
	}
	r = runBinary(t, "", "agentunlock", "--terminal")
	if r.code == 0 || !strings.Contains(r.stderr, "private interactive") {
		t.Fatalf("terminal: %+v", r)
	}
}

func TestDesktopCoalesces(t *testing.T) {
	_, _, calls := desktopFixture(t)
	results := make(chan error, 8)
	for range cap(results) {
		go func() { results <- checkPromptedOperation("get") }()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("%d dialogs", calls.Load())
	}
}

func TestDesktopRetryOnlyLocked(t *testing.T) {
	_, _, calls := desktopFixture(t)
	if retryLockedRead(errors.New("other")) || calls.Load() != 0 {
		t.Fatal("retried unrelated error")
	}
	_, err := Get("svc", "acct")
	if !retryLockedRead(err) || calls.Load() != 1 {
		t.Fatalf("locked read: %v", err)
	}
	if got, e := Get("svc", "acct"); e != nil || got != "seed" {
		t.Fatal("locked read not recovered")
	}
}
