package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"testing"
	"time"
)

// captureLog redirects the standard logger for one test and returns the
// buffer. The logger serializes writes, so reading after finish() is safe.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(SetLogOutput)
	return &buf
}

func mcpCallLine(id int, tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, args)
}

func initLine(name string) string {
	n, _ := json.Marshal(name)
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":100,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":%s,"version":"1"}}}`, n)
}

// runLogged feeds lines through serveMCP and returns the mcp log lines.
func runLogged(t *testing.T, handler func(mcpToolCall) *mcpResponse, lines ...string) []string {
	t.Helper()
	buf := captureLog(t)
	h := newMCPHarness(t, handler)
	for _, l := range lines {
		h.send(l)
		h.next() // each request gets one response; wait so input is not closed early
	}
	h.finish()
	var out []string
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, " mcp ") {
			out = append(out, l)
		}
	}
	return out
}

func okTool(mcpToolCall) *mcpResponse {
	return &mcpResponse{JSONRPC: "2.0", Result: mcpToolCallResponse{Content: []map[string]any{}}}
}

func TestMCPLogCarriesClientNameAndOk(t *testing.T) {
	lines := runLogged(t, okTool, initLine("claude-code"),
		mcpCallLine(1, "omaseal_get", `{"service":"svc","account":"acct"}`))
	if len(lines) != 1 {
		t.Fatalf("want exactly one mcp line, got %q", lines)
	}
	if !strings.HasSuffix(lines[0], " mcp omaseal_get svc/acct client=claude-code result=ok waited=0") {
		t.Fatalf("unexpected line: %q", lines[0])
	}
}

func TestMCPLogNoInitializeIsUnknown(t *testing.T) {
	lines := runLogged(t, okTool, mcpCallLine(1, "omaseal_list", `{}`))
	if len(lines) != 1 || !strings.Contains(lines[0], "client=unknown ") {
		t.Fatalf("want client=unknown, got %q", lines)
	}
}

func TestMCPLogDeniedResult(t *testing.T) {
	denied := func(req mcpToolCall) *mcpResponse {
		return toolErrorResp(req, newError("manifest_denied", "omaseal manifest check", fmt.Errorf("denied")))
	}
	lines := runLogged(t, denied, initLine("cursor"),
		mcpCallLine(1, "omaseal_get", `{"service":"bank","account":"root"}`))
	if len(lines) != 1 {
		t.Fatalf("want exactly one mcp line (no extra op= line), got %q", lines)
	}
	if !strings.HasSuffix(lines[0], " mcp omaseal_get bank/root client=cursor result=manifest_denied waited=0") {
		t.Fatalf("unexpected line: %q", lines[0])
	}
}

func TestMCPLogWaitedSeconds(t *testing.T) {
	waits := func(req mcpToolCall) *mcpResponse {
		recordMCPWait(req.context(), 3*time.Second+400*time.Millisecond)
		return okTool(req)
	}
	lines := runLogged(t, waits, initLine("claude-code"),
		mcpCallLine(1, "omaseal_get", `{"service":"svc","account":"acct"}`))
	if len(lines) != 1 || !strings.HasSuffix(lines[0], "result=ok waited=3") {
		t.Fatalf("want waited=3, got %q", lines)
	}
}

func TestMCPLogHostileClientNameIsSanitized(t *testing.T) {
	lines := runLogged(t, okTool, initLine("evil client\" result=ok\x07\n"+strings.Repeat("x", 80)),
		mcpCallLine(1, "omaseal_list", `{}`))
	if len(lines) != 1 {
		t.Fatalf("hostile name forged extra lines: %q", lines)
	}
	m := regexp.MustCompile(` client=([A-Za-z0-9._-]+) result=ok waited=0$`).FindStringSubmatch(lines[0])
	if m == nil || len(m[1]) != 48 {
		t.Fatalf("client not reduced to <=48 allowed chars: %q", lines[0])
	}
}

func TestSanitizeClientName(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"claude-code", "claude-code"},
		{"Cursor_1.2", "Cursor_1.2"},
		{"", "unknown"},
		{"   ", "unknown"},
		{"\x00\x01\"'", "unknown"},
		{"my agent \"v2\"", "myagentv2"},
		{strings.Repeat("a", 60), strings.Repeat("a", 48)},
	} {
		if got := sanitizeClientName(c.in); got != c.want {
			t.Errorf("sanitizeClientName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMCPClientNameAccessor(t *testing.T) {
	runLogged(t, okTool, initLine("zed"))
	if got := mcpClientName(); got != "zed" {
		t.Fatalf("mcpClientName() = %q, want zed", got)
	}
}
