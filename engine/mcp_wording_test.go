package main

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

var cmdTextRE = regexp.MustCompile(`(?i)\bomaseal (agent|get|set|resolve|list|unlock|manifest|mode|doctor|migrate|backup|ask-save|reads|stats|flag)\b`)

// wordingViolation names the first command-like text in s, or "".
func wordingViolation(s string) string {
	low := strings.ToLower(s)
	switch {
	case strings.Contains(s, "omaseal "):
		return `"omaseal " command text`
	case cmdTextRE.MatchString(s):
		return "omaseal subcommand text"
	case strings.Contains(s, "`"):
		return "backticked text"
	case strings.Contains(low, "run `"), strings.Contains(low, "run \""):
		return `"run" phrasing`
	case strings.Contains(low, "tell the user to run"), strings.Contains(low, "ask the user to run"):
		return `"tell the user to run" phrasing`
	}
	return ""
}

func TestWordingInstructionsAndToolDescriptionsHaveNoCommands(t *testing.T) {
	if v := wordingViolation(mcpInstructions); v != "" {
		t.Errorf("instructions contain %s:\n%s", v, mcpInstructions)
	}
	for _, want := range []string{"omaseal_run", "unlock_pending", "unlock_declined", "unlock_timeout", "use_inject"} {
		if !strings.Contains(mcpInstructions, want) {
			t.Errorf("instructions do not mention %s", want)
		}
	}
	tools, _ := mcpToolsResult["tools"].([]map[string]any)
	if len(tools) == 0 {
		t.Fatal("no tools listed")
	}
	for _, tool := range tools {
		blob, _ := json.Marshal(tool) // description plus schema text
		if v := wordingViolation(string(blob)); v != "" {
			t.Errorf("tool %v contains %s: %s", tool["name"], v, blob)
		}
	}
}

// Every code an MCP tool can return, with the CLI-style help the code
// carries on the CLI surface.
var mcpReachableCodes = map[string]string{
	"agent_locked":             "omaseal agent mode open",
	"agent_unauthorized":       "omaseal agent unlock",
	"agent_policy_read":        "omaseal doctor",
	"manifest_denied":          "omaseal manifest check svc acct",
	"manifest_error":           "omaseal manifest",
	"locked":                   "omaseal agent unlock (or run omaseal get in a terminal)",
	"not_found":                "omaseal set svc acct",
	"invalid_name":             "omaseal set <service> <account>",
	"invalid_input":            "see the omaseal_run input schema",
	"invalid_sort":             "omaseal list --sort=used|recent|name",
	"run_failed":               "check command and cwd",
	"cancelled":                "request cancelled by the client",
	"keyring_timeout":          "retry, or restart gnome-keyring — see omaseal doctor",
	"keyring_unavailable":      "omaseal doctor",
	"store_uninitialized":      "run `omaseal get` once in a terminal to initialize the native store",
	"unsupported_store_format": "upgrade omaseal",
	"replica_readonly":         "this instance is a read-only replica — write on the primary and sync",
	"rate_limited":             "retry in 5s",
	"no_gui_session":           "run `omaseal ask-save <service> <account>` from a desktop session, or `omaseal set` in a terminal",
	"no_gui_prompter":          "install zenity or pinentry, or run `omaseal set a b` in a terminal",
	"prompt_cancelled":         "omaseal resolve <service> <account>",
	"prompt_failed":            "omaseal doctor",
	"tamper":                   "omaseal doctor",
	"unlock_denied":            "omaseal agent unlock",
	"wrong_backend":            `set {"backend": "native"} in /x/config`,
	"use_inject":               "call omaseal_run with an env map",
	"some_future_code":         "omaseal frobnicate",
	"unknown_error":            "omaseal doctor",
}

func TestWordingMCPRenderedErrorsHaveNoCommands(t *testing.T) {
	codes := map[string]string{}
	for c, h := range mcpReachableCodes {
		codes[c] = h
	}
	outcomes := []string{unlockDeclined, unlockTimeout, unlockUnavailable, unlockPending}
	for _, c := range outcomes {
		codes[c] = "omaseal agent unlock"
	}
	for code, help := range codes {
		resp := toolErrorResp(mcpToolCall{}, newError(code, help, errors.New("boom")))
		_, txt := mcpIsError(t, resp)
		if v := wordingViolation(txt); v != "" {
			t.Errorf("code %s renders %s: %q", code, v, txt)
		}
		if !strings.Contains(txt, "code: "+code) {
			t.Errorf("code %s missing from %q", code, txt)
		}
	}
	// The real outcome errors carry their own agent-written text.
	for _, c := range outcomes {
		_, txt := mcpIsError(t, toolErrorResp(mcpToolCall{}, unlockOutcomeError(c, 90*time.Second)))
		if v := wordingViolation(txt); v != "" {
			t.Errorf("outcome %s renders %s: %q", c, v, txt)
		}
	}
}

func TestWordingKnownCodesGetAgentGuidance(t *testing.T) {
	cases := map[string]string{
		"agent_unauthorized": "writes do not prompt",
		"agent_locked":       "continue without secrets",
		"manifest_denied":    "denies agent access",
	}
	for code, want := range cases {
		_, txt := mcpIsError(t, toolErrorResp(mcpToolCall{}, newError(code, "omaseal agent unlock", errors.New("x"))))
		if !strings.Contains(txt, want) {
			t.Errorf("%s help = %q, want %q", code, txt, want)
		}
	}
}

// The CLI keeps its own help strings; only the MCP rendering changes.
func TestWordingCLIHelpUnchanged(t *testing.T) {
	err := newError("agent_unauthorized", "omaseal agent unlock", errors.New("x"))
	if helpFromError(err) != "omaseal agent unlock" {
		t.Fatalf("CLI help changed: %q", helpFromError(err))
	}
}

// Real flows: errors produced by the actual gates render without commands.
func TestWordingRealGateErrorsHaveNoCommands(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "lock", false)
	noUnlockPrompt(t)
	setMCPClientName("claude-code")
	_ = ms.set("svc", "acct", "sekrit")
	_ = ms.set("denied", "acct", "x")
	writeManifest(t, cfg, "DENY denied/*\n")
	for _, c := range []struct{ tool, svc string }{
		{"omaseal_get", "svc"}, {"omaseal_set", "svc"}, {"omaseal_get", "denied"}, {"omaseal_delete", "svc"},
	} {
		isErr, txt := mcpIsError(t, mcpCall(c.tool, map[string]any{"service": c.svc, "account": "acct", "secret": "v"}))
		if !isErr {
			t.Fatalf("%s %s: expected an error, got %q", c.tool, c.svc, txt)
		}
		if v := wordingViolation(txt); v != "" {
			t.Errorf("%s %s renders %s: %q", c.tool, c.svc, v, txt)
		}
	}
	writeAgentPolicy(t, cfg, "ask", false)
	isErr, txt := mcpIsError(t, mcpCall("omaseal_set", map[string]any{"service": "svc", "account": "acct", "secret": "v"}))
	if !isErr || !strings.Contains(txt, "agent_unauthorized") || wordingViolation(txt) != "" {
		t.Errorf("ask-mode write: isErr=%v %q", isErr, txt)
	}
}

func statusMap(t *testing.T) map[string]any {
	t.Helper()
	s, err := agentStatusJSON()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestStatusUnlockPendingAndCooldownFields(t *testing.T) {
	cfg, _ := mcpFixture(t)
	writeAgentPolicy(t, cfg, "ask", false)

	m := statusMap(t)
	if m["unlock_pending"] != false || m["cooldown_remaining_s"] != float64(0) || m["locked"] != true {
		t.Fatalf("idle ask-mode status: %v", m)
	}

	c := newUnlockCoordinator()
	now := c.now()
	if err := c.writeState(unlockState{Pending: true, PID: c.pid, DeadlineMS: now.Add(time.Minute).UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	if m := statusMap(t); m["unlock_pending"] != true {
		t.Fatalf("pending status: %v", m)
	}

	if err := c.writeState(unlockState{CooldownCode: unlockDeclined, CooldownUntilMS: now.Add(90 * time.Second).UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	m = statusMap(t)
	if n, _ := m["cooldown_remaining_s"].(float64); n < 85 || n > 90 || m["unlock_pending"] != false {
		t.Fatalf("cooldown status: %v", m)
	}
}

func TestStatusLockedFieldFollowsMode(t *testing.T) {
	cfg, _ := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	if m := statusMap(t); m["locked"] != false {
		t.Fatalf("open mode on a non-native store must not be locked: %v", m)
	}
	writeAgentPolicy(t, cfg, "lock", false)
	if m := statusMap(t); m["locked"] != true {
		t.Fatalf("lock mode must be locked: %v", m)
	}
}
