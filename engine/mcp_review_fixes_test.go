package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// #2: use_inject and invalid_input keep their own agent-written help, and
// the command heuristic no longer fires on the tool name omaseal_run.
func TestMCPAgentHelpKeepsUseInjectAndInvalidInput(t *testing.T) {
	cases := map[string]string{
		"use_inject":    "call omaseal_run with a command argv and an env map instead",
		"invalid_input": "fix the arguments to match the omaseal_run input schema and call again",
	}
	for code, want := range cases {
		if got := mcpAgentHelp(code, "whatever the CLI says"); got != want {
			t.Errorf("%s help = %q, want %q", code, got, want)
		}
		if v := wordingViolation(want); v != "" {
			t.Errorf("%s help contains %s", code, v)
		}
		_, txt := mcpIsError(t, toolErrorResp(mcpToolCall{}, newError(code, "see the omaseal_run input schema", errors.New("x"))))
		if strings.Contains(txt, "continue without it") || !strings.Contains(txt, "omaseal_run") {
			t.Errorf("%s rendered the generic give-up line: %q", code, txt)
		}
	}
	if helpLooksLikeCommand("see the omaseal_run input schema") || helpLooksLikeCommand("call omaseal_run with an env map") {
		t.Error("omaseal_run mentions must not look like a command")
	}
	if !helpLooksLikeCommand("run the thing") {
		t.Error("a real run command must still look like a command")
	}
}

// #5: a store with no passphrase unlock keeps agent_unauthorized.
func TestMCPUnlockNonNativeStoreKeepsAgentUnauthorized(t *testing.T) {
	f := newUnlockFixture(t, "ask")
	mcpUnlockSupported = func() bool { return false }
	isErr, txt := mcpIsError(t, mcpCallAs("omaseal_get", "svc", "acct"))
	if !isErr || !strings.Contains(txt, "agent_unauthorized") || strings.Contains(txt, "unlock_unavailable") {
		t.Fatalf("want agent_unauthorized, got %q", txt)
	}
	if f.calls.Load() != 0 || f.w.prompts.Load() != 0 {
		t.Fatalf("coordinator reached on an unsupported store: calls=%d prompts=%d", f.calls.Load(), f.w.prompts.Load())
	}
}

// #6: policy changed while the prompt was open; the gates run again.
func TestMCPUnlockGatesRerunAfterWait(t *testing.T) {
	cases := []struct {
		name   string
		change func(t *testing.T, f *unlockFixture)
		code   string
	}{
		{"deny", func(t *testing.T, f *unlockFixture) { writeManifest(t, f.cfg, "DENY svc/*\n") }, "manifest_denied"},
		{"lock", func(t *testing.T, f *unlockFixture) { writeAgentPolicy(t, f.cfg, "lock", false) }, "agent_locked"},
	}
	for _, c := range cases {
		t.Run("gateSecretRead/"+c.name, func(t *testing.T) {
			f := newUnlockFixture(t, "ask")
			f.w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
				c.change(t, f)
				return "right", nil
			}
			isErr, txt := mcpIsError(t, mcpCallAs("omaseal_get", "svc", "acct"))
			if !isErr || !strings.Contains(txt, c.code) || strings.Contains(txt, "sekrit") {
				t.Fatalf("want %s and no value, got %q", c.code, txt)
			}
		})
		t.Run("readSecretOnDemand/"+c.name, func(t *testing.T) {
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
				c.change(t, f)
				unlocked.Store(true)
				return "right", nil
			}
			isErr, txt := mcpIsError(t, mcpCallAs("omaseal_get", "svc", "acct"))
			if !isErr || !strings.Contains(txt, c.code) || strings.Contains(txt, "sekrit") {
				t.Fatalf("want %s and no value, got %q", c.code, txt)
			}
		})
	}
}

// #13: a prompter that fails is unavailable, not a decline with a 5-minute hold.
func TestUnlockCoordinatorPrompterFailureIsUnavailableNotDeclined(t *testing.T) {
	w := newUDWorld(t)
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		return "", errors.New("zenity: exit status 3")
	}
	c := w.coordinator(os.Getpid())
	code, rem, _ := c.request(context.Background(), udReq, 5*time.Second)
	if code != unlockUnavailable {
		t.Fatalf("code=%q, want %s", code, unlockUnavailable)
	}
	if st := c.readState(); st.CooldownCode != unlockUnavailable || rem > unlockUnavailableTTL {
		t.Fatalf("state=%+v rem=%v, want the short unavailable hold", st, rem)
	}
}

// #8: omaseal_run carries the rotation warning that get/resolve emit.
func TestMCPRunCarriesRotationWarning(t *testing.T) {
	runFixture(t)
	stubFlagsFile(t)
	stubListItem(t, "svc", "acct")
	if err := FlagRotation("svc", "acct", "token in log", "test"); err != nil {
		t.Fatal(err)
	}
	resp := mcpCall("omaseal_run", runArgs([]string{"sh", "-c", "true"}, map[string]string{"TOKEN": "svc/acct"}, nil))
	isErr, txt := mcpIsError(t, resp)
	if isErr {
		t.Fatalf("unexpected error: %s", txt)
	}
	var out struct {
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "flagged for rotation") || strings.Contains(txt, "sekrit-value") {
		t.Fatalf("warnings = %v in %s", out.Warnings, txt)
	}
	// An unflagged secret adds no warnings key.
	resp = mcpCall("omaseal_run", runArgs([]string{"sh", "-c", "true"}, map[string]string{"TOKEN": "svc/spaced"}, nil))
	_, txt = mcpIsError(t, resp)
	if strings.Contains(txt, "warnings") {
		t.Fatalf("unflagged secret produced warnings: %s", txt)
	}
}

// #12: cancelling the lifecycle context ends a running prompt and releases
// the flock before shutdown returns.
func TestUnlockLifecycleShutdownEndsRunningPrompt(t *testing.T) {
	w := newUDWorld(t)
	started := make(chan struct{})
	var ended atomic.Bool
	w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		close(started)
		<-ctx.Done()
		ended.Store(true)
		return "", ctx.Err()
	}
	c := w.coordinator(os.Getpid())
	code, _, _ := c.request(context.Background(), udReq, 50*time.Millisecond)
	if code != unlockPending {
		t.Fatalf("code=%q, want pending while the prompt is open", code)
	}
	<-started
	begin := time.Now()
	unlockLifecycleShutdown(5 * time.Second)
	if !ended.Load() {
		t.Fatal("prompt did not end on lifecycle cancel")
	}
	if time.Since(begin) > 3*time.Second {
		t.Fatalf("shutdown took %v", time.Since(begin))
	}
	f, got, err := tryLockFile(c.lockPath())
	if err != nil || !got {
		t.Fatalf("flock still held after shutdown: got=%v err=%v", got, err)
	}
	unlockFile(f)
}
