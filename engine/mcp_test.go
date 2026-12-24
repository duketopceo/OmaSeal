package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func callTool(t *testing.T, name, argsJSON string) *mcpResponse {
	t.Helper()
	setupAgentEnv(t)
	// Ungated tools require an explicit open policy now — the default is ask.
	if err := saveAgentPolicy(AgentPolicy{Mode: "open"}); err != nil {
		t.Fatalf("save policy: %v", err)
	}
	resp := callMCPTool(mcpToolCall{Name: name, Arguments: json.RawMessage(argsJSON)})
	if resp == nil || resp.Error != nil {
		t.Fatalf("%s: protocol error %v", name, resp)
	}
	return resp
}

func toolResult(r *mcpResponse) mcpToolCallResponse {
	b, _ := json.Marshal(r.Result)
	var out mcpToolCallResponse
	_ = json.Unmarshal(b, &out)
	return out
}

func TestMCPStatusToolUngated(t *testing.T) {
	resp := callTool(t, "omaseal_status", `{}`)
	out := toolResult(resp)
	if out.IsError || len(out.Content) == 0 {
		t.Fatalf("status failed: %+v", out)
	}
	var d map[string]any
	if err := json.Unmarshal([]byte(out.Content[0]["text"].(string)), &d); err != nil {
		t.Fatalf("status not JSON: %v", out.Content[0])
	}
	if _, ok := d["mode"]; !ok {
		t.Fatalf("status missing mode: %v", d)
	}
}

func TestMCPStatusUngatedWhenLocked(t *testing.T) {
	setupAgentEnv(t)
	if err := saveAgentPolicy(AgentPolicy{Mode: "lock"}); err != nil {
		t.Fatal(err)
	}
	resp := callMCPTool(mcpToolCall{Name: "omaseal_status", Arguments: json.RawMessage(`{}`)})
	out := toolResult(resp)
	if out.IsError {
		t.Fatal("status must stay readable while locked")
	}
}

func TestMCPSetRejectsInvalidName(t *testing.T) {
	resp := callTool(t, "omaseal_set", `{"service":"bad svc","account":"a","secret":"s"}`)
	out := toolResult(resp)
	if !out.IsError {
		t.Fatal("off-charset service name accepted on write")
	}
	if !strings.Contains(out.Content[0]["text"].(string), "invalid_name") {
		t.Fatalf("want invalid_name code: %v", out.Content[0])
	}
}

func TestMCPGetAcceptsRef(t *testing.T) {
	// A verbatim omaseal:// reference in the service field parses; the lookup
	// itself fails (nothing stored) but must reach the keyring, not the parser.
	resp := callTool(t, "omaseal_get", `{"service":"omaseal://browseros/work/apiKey"}`)
	out := toolResult(resp)
	if out.IsError && strings.Contains(out.Content[0]["text"].(string), "invalid_name") {
		t.Fatalf("ref rejected at parse: %v", out.Content[0])
	}
}

func TestMCPGetRejectsRefWithAccount(t *testing.T) {
	resp := callTool(t, "omaseal_get", `{"service":"omaseal://s/a","account":"extra"}`)
	out := toolResult(resp)
	if !out.IsError {
		t.Fatal("ref + account accepted")
	}
}

func TestToolOperationExcludesStatus(t *testing.T) {
	// omaseal_status must not be routed through the agent gate.
	if toolOperation("omaseal_status") != "" {
		t.Fatal("status tool is gated")
	}
}

func TestToolOperationCoversTestTools(t *testing.T) {
	// The test tools route through the global agent gate (mode lock
	// refuses before any egress).
	if got := toolOperation("omaseal_test"); got != "test" {
		t.Fatalf("toolOperation(omaseal_test) = %q, want test", got)
	}
	if got := toolOperation("omaseal_test_all"); got != "test_all" {
		t.Fatalf("toolOperation(omaseal_test_all) = %q, want test_all", got)
	}
}

// The instructions must document the test surface: when to test instead of
// get, what the verdicts mean, and that results cache onto omaseal_list.
func TestMCPInstructionsMentionTest(t *testing.T) {
	for _, want := range []string{
		"omaseal_test",
		"omaseal_test_all",
		"could_not_test",
		"scopes",
		"last_test_",
	} {
		if !strings.Contains(mcpInstructions, want) {
			t.Errorf("mcpInstructions missing %q", want)
		}
	}
}

// The instructions are the only guidance an agent gets for error codes:
// one unlock covers both locks, and session_unreachable is not a lock.
func TestMCPInstructionsCoverUnlockCodes(t *testing.T) {
	for _, want := range []string{
		"agent_unauthorized or locked",
		"one unlock opens the store and the agent session together",
		"session_unreachable",
		"do not ask the user to unlock",
		"XDG_RUNTIME_DIR",
		"manifest_denied",
		"unlock_pending",
		"do not start another unlock",
	} {
		if !strings.Contains(mcpInstructions, want) {
			t.Errorf("mcpInstructions missing %q", want)
		}
	}
}
