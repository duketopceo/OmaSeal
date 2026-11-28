package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// unlockFixture wires a locked ask-mode store, the display-free coordinator
// world, and counters for the coordinator seam.
type unlockFixture struct {
	t     *testing.T
	w     *udWorld
	cfg   string
	calls atomic.Int32
	off   atomic.Int64 // fake-clock offset for the waited= field
}

func newUnlockFixture(t *testing.T, mode string) *unlockFixture {
	t.Helper()
	f := &unlockFixture{t: t, w: newUDWorld(t)}
	cfg, ms := mcpFixture(t)
	f.cfg = cfg
	writeAgentPolicy(t, cfg, mode, false)
	_ = ms.set("svc", "acct", "sekrit")
	_ = ms.set("bank", "root", "hunter2")

	mk := func() *unlockCoordinator {
		c := f.w.coordinator(4242)
		c.unlock = func(pass string) error {
			if pass != "right" {
				return errors.New("wrong passphrase")
			}
			exp := time.Now().UTC().Add(10 * time.Minute)
			if err := writeSessionExpiry(exp); err != nil {
				return err
			}
			if err := writeSessionStart(agentRuntimeDir(), time.Now().UTC()); err != nil {
				return err
			}
			f.w.live.Store(true)
			return nil
		}
		return c
	}
	oldReq, oldNow, oldShort, oldSup := mcpRequestUnlock, mcpNow, mcpShortWait, mcpUnlockSupported
	mcpUnlockSupported = func() bool { return true } // the test store is a memStore
	mcpRequestUnlock = func(ctx context.Context, req unlockRequest, wait time.Duration) (string, time.Duration, error) {
		f.calls.Add(1)
		return mk().request(ctx, req, wait)
	}
	mcpNow = func() time.Time { return time.Now().Add(time.Duration(f.off.Load())) }
	t.Cleanup(func() { mcpRequestUnlock, mcpNow, mcpShortWait, mcpUnlockSupported = oldReq, oldNow, oldShort, oldSup })
	return f
}

// blockPrompt makes the fake prompt wait until release is called, then
// answer with the right passphrase.
func (f *unlockFixture) blockPrompt() (release func()) {
	ch := make(chan struct{})
	f.w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		select {
		case <-ch:
			return "right", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return func() { close(ch) }
}

func getLine(id int, svc, acct string) string {
	return mcpCallLine(id, "omaseal_get", fmt.Sprintf(`{"service":%q,"account":%q}`, svc, acct))
}

// mcpCallAs calls a tool directly (no dispatcher) as a claude-code client.
func mcpCallAs(tool, svc, acct string) *mcpResponse {
	setMCPClientName("claude-code")
	return mcpCall(tool, map[string]any{"service": svc, "account": acct})
}

func TestMCPUnlockAE1OkAfterPromptAndLogsWaited(t *testing.T) {
	f := newUnlockFixture(t, "ask")
	buf := captureLog(t)
	f.w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		f.off.Add(int64(3 * time.Second))
		return "right", nil
	}
	h := newMCPHarness(t, callMCPTool)
	h.send(initLine("claude-code"))
	h.next()
	h.send(getLine(1, "svc", "acct"))
	line := h.next()
	h.finish()
	if !strings.Contains(line, "sekrit") || strings.Contains(line, `"isError":true`) {
		t.Fatalf("want the secret after unlock, got %s", line)
	}
	if exp, ok := readSessionExpiry(); !ok || !exp.After(time.Now()) {
		t.Fatalf("unlock should leave an active agent session, got %v %v", exp, ok)
	}
	if !strings.Contains(buf.String(), "mcp omaseal_get svc/acct client=claude-code result=ok waited=3") {
		t.Fatalf("want result=ok with nonzero waited, log:\n%s", buf.String())
	}
	if f.w.prompts.Load() != 1 {
		t.Fatalf("prompts = %d, want 1", f.w.prompts.Load())
	}
}

func TestMCPUnlockResolveUnlocksToo(t *testing.T) {
	f := newUnlockFixture(t, "ask")
	isErr, txt := mcpIsError(t, mcpCallAs("omaseal_resolve", "svc", "acct"))
	if isErr || txt != "sekrit" || f.calls.Load() != 1 {
		t.Fatalf("resolve: isErr=%v txt=%q calls=%d", isErr, txt, f.calls.Load())
	}
}

func TestMCPUnlockAE3DenyNeverPrompts(t *testing.T) {
	f := newUnlockFixture(t, "ask")
	writeManifest(t, f.cfg, "DENY bank/*\n")
	for _, tool := range []string{"omaseal_get", "omaseal_resolve"} {
		isErr, txt := mcpIsError(t, mcpCallAs(tool, "bank", "root"))
		if !isErr || !strings.Contains(txt, "manifest_denied") {
			t.Fatalf("%s: want manifest_denied, got %q", tool, txt)
		}
	}
	if f.calls.Load() != 0 || f.w.prompts.Load() != 0 || f.w.notifs.Load() != 0 {
		t.Fatalf("DENY reached the coordinator: calls=%d prompts=%d notifs=%d", f.calls.Load(), f.w.prompts.Load(), f.w.notifs.Load())
	}
}

func TestMCPUnlockModeLockNeverPrompts(t *testing.T) {
	f := newUnlockFixture(t, "lock")
	for _, tool := range []string{"omaseal_get", "omaseal_resolve"} {
		isErr, txt := mcpIsError(t, mcpCallAs(tool, "svc", "acct"))
		if !isErr || !strings.Contains(txt, "agent_locked") {
			t.Fatalf("%s: want agent_locked, got %q", tool, txt)
		}
	}
	if f.calls.Load() != 0 || f.w.prompts.Load() != 0 {
		t.Fatalf("mode lock reached the coordinator: calls=%d prompts=%d", f.calls.Load(), f.w.prompts.Load())
	}
}

func TestMCPUnlockUnknownAndInvalidNamesNeverPrompt(t *testing.T) {
	f := newUnlockFixture(t, "ask")
	isErr, txt := mcpIsError(t, mcpCallAs("omaseal_get", "nope", "nada"))
	if !isErr || !strings.Contains(txt, "not_found") {
		t.Fatalf("want not_found, got %q", txt)
	}
	isErr, txt = mcpIsError(t, mcpCallAs("omaseal_get", "bad<name", "x"))
	if !isErr || !strings.Contains(txt, "invalid_name") {
		t.Fatalf("want invalid_name, got %q", txt)
	}
	if f.calls.Load() != 0 {
		t.Fatalf("coordinator called %d times for bad names", f.calls.Load())
	}
}

func TestMCPUnlockUnlockedStoreNeverCallsCoordinator(t *testing.T) {
	f := newUnlockFixture(t, "ask")
	writeSessionExpiryAt(t, time.Now().UTC().Add(10*time.Minute))
	for _, tool := range []string{"omaseal_get", "omaseal_resolve"} {
		isErr, txt := mcpIsError(t, mcpCallAs(tool, "svc", "acct"))
		if isErr || txt != "sekrit" {
			t.Fatalf("%s: isErr=%v txt=%q", tool, isErr, txt)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatalf("coordinator called %d times on an unlocked store", f.calls.Load())
	}
}

func TestMCPUnlockCodexGetsPendingThenRetryJoinsAndSucceeds(t *testing.T) {
	f := newUnlockFixture(t, "ask")
	mcpShortWait = 150 * time.Millisecond
	release := f.blockPrompt()
	buf := captureLog(t)
	h := newMCPHarness(t, callMCPTool)
	h.send(initLine("Codex"))
	h.next()
	h.send(getLine(1, "svc", "acct"))
	line := h.next()
	if !strings.Contains(line, "unlock_pending") || strings.Contains(line, "sekrit") {
		t.Fatalf("want unlock_pending at the wait limit, got %s", line)
	}
	if f.w.prompts.Load() != 1 {
		t.Fatalf("prompt must stay open after pending, prompts=%d", f.w.prompts.Load())
	}
	h.send(getLine(2, "svc", "acct"))
	time.Sleep(50 * time.Millisecond)
	release()
	line = h.next()
	h.finish()
	if !strings.Contains(line, "sekrit") || strings.Contains(line, `"isError":true`) {
		t.Fatalf("retry should receive the secret, got %s", line)
	}
	if f.w.prompts.Load() != 1 {
		t.Fatalf("retry must join, not re-prompt: prompts=%d", f.w.prompts.Load())
	}
	if !strings.Contains(buf.String(), "client=Codex result=unlock_pending") {
		t.Fatalf("pending not logged:\n%s", buf.String())
	}
}

func TestMCPUnlockClaudeCodeWaitsPastShortWait(t *testing.T) {
	f := newUnlockFixture(t, "ask")
	mcpShortWait = 50 * time.Millisecond
	release := f.blockPrompt()
	h := newMCPHarness(t, callMCPTool)
	h.send(initLine("claude-code"))
	h.next()
	h.send(getLine(1, "svc", "acct"))
	time.Sleep(300 * time.Millisecond) // well past the short wait
	release()
	line := h.next()
	h.finish()
	if !strings.Contains(line, "sekrit") {
		t.Fatalf("claude-code should wait for the owner and get the secret, got %s", line)
	}
}

func TestMCPUnlockCancelLeavesPromptForAnotherWaiter(t *testing.T) {
	f := newUnlockFixture(t, "ask")
	release := f.blockPrompt()
	h := newMCPHarness(t, callMCPTool)
	h.send(initLine("claude-code"))
	h.next()
	h.send(getLine(2, "svc", "acct"))
	waitFor(t, "prompt open", func() bool { return f.w.prompts.Load() == 1 })
	h.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`)
	time.Sleep(100 * time.Millisecond)
	if f.w.prompts.Load() != 1 {
		t.Fatalf("cancel must not re-prompt")
	}
	h.send(getLine(3, "svc", "acct"))
	time.Sleep(50 * time.Millisecond)
	release()
	line := h.next()
	rest := h.finish()
	if !strings.Contains(line, `"id":3`) || !strings.Contains(line, "sekrit") {
		t.Fatalf("first response must be id 3 with the secret (nothing for cancelled id 2), got %s", line)
	}
	for _, l := range rest {
		if strings.Contains(l, `"id":2`) {
			t.Fatalf("cancelled request got a response: %s", l)
		}
	}
}

func TestMCPUnlockNativeLockedErrorUnlocksAndRetriesRead(t *testing.T) {
	f := newUnlockFixture(t, "open")
	var unlocked atomic.Bool
	oldGet := storeGet
	storeGet = func(service, account string) (string, error) {
		if !unlocked.Load() {
			return "", newError("locked", "x", errNativeLocked)
		}
		return oldGet(service, account)
	}
	t.Cleanup(func() { storeGet = oldGet })
	f.w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		unlocked.Store(true)
		return "right", nil
	}
	isErr, txt := mcpIsError(t, mcpCallAs("omaseal_get", "svc", "acct"))
	if isErr || txt != "sekrit" || f.calls.Load() != 1 {
		t.Fatalf("isErr=%v txt=%q calls=%d", isErr, txt, f.calls.Load())
	}
}

func TestMCPUnlockOutcomesCarryNamedCodesWithoutCommands(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, f *unlockFixture)
		code  string
	}{
		{"declined", func(t *testing.T, f *unlockFixture) {
			f.w.promptFn = func(ctx context.Context, a, b, c string) (string, error) { return "", errPromptCancelled }
		}, "unlock_declined"},
		{"unavailable", func(t *testing.T, f *unlockFixture) {
			t.Setenv("WAYLAND_DISPLAY", "")
			t.Setenv("DISPLAY", "")
		}, "unlock_unavailable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newUnlockFixture(t, "ask")
			c.setup(t, f)
			isErr, txt := mcpIsError(t, mcpCallAs("omaseal_get", "svc", "acct"))
			if !isErr || !strings.Contains(txt, "code: "+c.code) {
				t.Fatalf("want %s, got %q", c.code, txt)
			}
			if strings.Contains(txt, "omaseal ") || strings.Contains(txt, "agent unlock") {
				t.Fatalf("agent-facing text names a command: %q", txt)
			}
		})
	}
}

func TestMCPUnlockErrorTextsHaveNoCommands(t *testing.T) {
	for _, code := range []string{unlockDeclined, unlockTimeout, unlockUnavailable, unlockPending} {
		err := unlockOutcomeError(code, 42*time.Second)
		if codeFromError(err) != code {
			t.Errorf("code %q mapped to %q", code, codeFromError(err))
		}
		txt := err.Error() + " " + helpFromError(err)
		if strings.Contains(txt, "omaseal ") || strings.Contains(txt, "`") {
			t.Errorf("%s text names a command: %q", code, txt)
		}
	}
	if txt := unlockOutcomeError(unlockDeclined, 42*time.Second).Error(); !strings.Contains(txt, "42s") {
		t.Errorf("declined text should carry the cooldown: %q", txt)
	}
}

func TestMCPUnlockWaitSelection(t *testing.T) {
	t.Setenv("OMASEAL_MCP_WAIT_SECONDS", "")
	short, full := 50*time.Second, unlockPromptWindow
	for _, c := range []struct {
		client string
		want   time.Duration
	}{
		{"codex", short}, {"Codex", short}, {"cursor", short}, {"Cursor", short},
		{"unknown", short}, {"zed", short},
		{"claude-code", full}, {"Claude-Code", full}, {"opencode", full},
	} {
		if got := mcpUnlockWait(c.client); got != c.want {
			t.Errorf("mcpUnlockWait(%q) = %v, want %v", c.client, got, c.want)
		}
	}
	t.Setenv("OMASEAL_MCP_WAIT_SECONDS", "120")
	if got := mcpUnlockWait("codex"); got != 120*time.Second {
		t.Errorf("override for codex = %v", got)
	}
	t.Setenv("OMASEAL_MCP_WAIT_SECONDS", "7")
	if got := mcpUnlockWait("claude-code"); got != 7*time.Second {
		t.Errorf("override for claude-code = %v", got)
	}
	for _, bad := range []string{"0", "-5", "abc", "1.5"} {
		t.Setenv("OMASEAL_MCP_WAIT_SECONDS", bad)
		if got := mcpUnlockWait("codex"); got != short {
			t.Errorf("bad override %q should be ignored, got %v", bad, got)
		}
	}
}
