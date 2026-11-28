package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// runFixture is an open-mode store with three secrets; the unlock seam is
// stubbed so nothing can draw a dialog.
func runFixture(t *testing.T) (cfg string, ms *memStore) {
	t.Helper()
	cfg, ms = mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	noUnlockPrompt(t)
	setMCPClientName("claude-code")
	_ = ms.set("svc", "acct", "sekrit-value")
	_ = ms.set("svc", "spaced", "  padded-secret  ")
	_ = ms.set("bank", "root", "hunter2-denied")
	return cfg, ms
}

func runArgs(cmd []string, env map[string]string, extra map[string]any) map[string]any {
	a := map[string]any{"command": cmd, "env": env}
	for k, v := range extra {
		a[k] = v
	}
	return a
}

type runOut struct {
	ExitCode int    `json:"exit_code"`
	TimedOut bool   `json:"timed_out"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

func decodeRun(t *testing.T, resp *mcpResponse) (runOut, string) {
	t.Helper()
	raw, _ := json.Marshal(resp)
	isErr, txt := mcpIsError(t, resp)
	if isErr {
		t.Fatalf("unexpected tool error: %s", txt)
	}
	var out runOut
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		t.Fatalf("result is not run JSON: %q: %v", txt, err)
	}
	return out, string(raw)
}

func TestMCPRunScrubsValueFromResult(t *testing.T) {
	runFixture(t)
	resp := mcpCall("omaseal_run", runArgs(
		[]string{"sh", "-c", `printf %s "$TOKEN"; printf %s "$TOKEN" >&2`},
		map[string]string{"TOKEN": "svc/acct"}, nil))
	out, raw := decodeRun(t, resp)
	if out.ExitCode != 0 || out.TimedOut || out.Stdout != "***" || out.Stderr != "***" {
		t.Fatalf("got %+v", out)
	}
	if strings.Contains(raw, "sekrit-value") {
		t.Fatalf("raw value in response: %s", raw)
	}
}

func TestMCPRunScrubsTrimmedAndOmasealRef(t *testing.T) {
	runFixture(t)
	resp := mcpCall("omaseal_run", runArgs(
		[]string{"sh", "-c", `echo "[$P]"; echo "<padded-secret>"`},
		map[string]string{"P": "omaseal://svc/spaced"}, nil))
	out, raw := decodeRun(t, resp)
	if strings.Contains(raw, "padded-secret") {
		t.Fatalf("trimmed value leaked: %s", raw)
	}
	if out.Stdout != "[***]\n<***>\n" {
		t.Fatalf("stdout = %q", out.Stdout)
	}
}

func TestMCPRunExitCodePassesThrough(t *testing.T) {
	runFixture(t)
	out, _ := decodeRun(t, mcpCall("omaseal_run", runArgs(
		[]string{"sh", "-c", "exit 7"}, map[string]string{"T": "svc/acct"}, nil)))
	if out.ExitCode != 7 {
		t.Fatalf("exit = %d", out.ExitCode)
	}
}

func TestMCPRunDenyNeverRuns(t *testing.T) {
	cfg, _ := runFixture(t)
	writeManifest(t, cfg, "DENY bank/*\n")
	marker := filepath.Join(t.TempDir(), "ran")
	resp := mcpCall("omaseal_run", runArgs(
		[]string{"sh", "-c", "touch " + marker},
		map[string]string{"A": "svc/acct", "B": "bank/root"}, nil))
	isErr, txt := mcpIsError(t, resp)
	if !isErr || !strings.Contains(txt, "manifest_denied") || !strings.Contains(txt, "B") || !strings.Contains(txt, "bank/root") {
		t.Fatalf("want manifest_denied naming B and bank/root, got %q", txt)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("command ran despite DENY")
	}
	if strings.Contains(txt, "hunter2-denied") || strings.Contains(txt, "sekrit-value") {
		t.Fatalf("value in error: %q", txt)
	}
}

func TestMCPRunModeLockRefuses(t *testing.T) {
	cfg, _ := runFixture(t)
	writeAgentPolicy(t, cfg, "lock", false)
	isErr, txt := mcpIsError(t, mcpCall("omaseal_run", runArgs(
		[]string{"true"}, map[string]string{"A": "svc/acct"}, nil)))
	if !isErr || !strings.Contains(txt, "agent_locked") {
		t.Fatalf("got %q", txt)
	}
}

func TestMCPRunInvalidNameBeforeResolve(t *testing.T) {
	runFixture(t)
	calls := 0
	old := storeGet
	storeGet = func(s, a string) (string, error) { calls++; return old(s, a) }
	t.Cleanup(func() { storeGet = old })
	for _, env := range []map[string]string{{"1BAD": "svc/acct"}, {"OK": "svc/acct", "BAD-NAME": "svc/acct"}, {"": "svc/acct"}} {
		isErr, txt := mcpIsError(t, mcpCall("omaseal_run", runArgs([]string{"true"}, env, nil)))
		if !isErr || !strings.Contains(txt, "invalid_input") {
			t.Fatalf("%v: got %q", env, txt)
		}
	}
	if calls != 0 {
		t.Fatalf("secret resolved before validation: %d reads", calls)
	}
}

func TestMCPRunInvalidShapes(t *testing.T) {
	runFixture(t)
	cases := map[string]map[string]any{
		"empty command": runArgs([]string{}, map[string]string{"A": "svc/acct"}, nil),
		"empty env":     runArgs([]string{"true"}, map[string]string{}, nil),
		"bad ref":       runArgs([]string{"true"}, map[string]string{"A": "nosplit"}, nil),
		"timeout 0":     runArgs([]string{"true"}, map[string]string{"A": "svc/acct"}, map[string]any{"timeout_s": 0}),
		"timeout 601":   runArgs([]string{"true"}, map[string]string{"A": "svc/acct"}, map[string]any{"timeout_s": 601}),
	}
	for name, args := range cases {
		isErr, txt := mcpIsError(t, mcpCall("omaseal_run", args))
		if !isErr || !strings.Contains(txt, "invalid_input") {
			t.Fatalf("%s: got %q", name, txt)
		}
	}
}

func TestMCPRunTimeoutKillsGroup(t *testing.T) {
	runFixture(t)
	marker := filepath.Join(t.TempDir(), "child-survived")
	start := time.Now()
	// The backgrounded grandchild would write the marker after 3s if the
	// group were not killed.
	out, _ := decodeRun(t, mcpCall("omaseal_run", runArgs(
		[]string{"sh", "-c", "(sleep 3; touch " + marker + ") & sleep 30"},
		map[string]string{"T": "svc/acct"}, map[string]any{"timeout_s": 1})))
	if !out.TimedOut {
		t.Fatalf("want timed_out, got %+v", out)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	time.Sleep(3500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("grandchild survived the timeout")
	}
}

func TestMCPRunTruncatesAndScrubsAcrossCut(t *testing.T) {
	runFixture(t)
	// The value straddles the 64 KiB boundary of the raw stream.
	script := `head -c 65530 /dev/zero | tr '\0' x; printf %s "$T"; head -c 70000 /dev/zero | tr '\0' y`
	out, raw := decodeRun(t, mcpCall("omaseal_run", runArgs(
		[]string{"sh", "-c", script}, map[string]string{"T": "svc/acct"}, nil)))
	for _, frag := range []string{"sekrit", "-value", "krit-v"} {
		if strings.Contains(raw, frag) {
			t.Fatalf("fragment %q leaked across the cut", frag)
		}
	}
	if !strings.Contains(out.Stdout, "[output truncated") {
		t.Fatalf("no truncation marker")
	}
	if len(out.Stdout) > 64*1024+256 {
		t.Fatalf("stdout too long: %d", len(out.Stdout))
	}
	if !strings.Contains(out.Stdout, "***") {
		t.Fatalf("expected the scrubbed value before the cut")
	}
}

func TestMCPRunHugeOutputDoesNotHang(t *testing.T) {
	runFixture(t)
	out, _ := decodeRun(t, mcpCall("omaseal_run", runArgs(
		[]string{"sh", "-c", "head -c 20000000 /dev/zero | tr '\\0' z"},
		map[string]string{"T": "svc/acct"}, nil)))
	if out.ExitCode != 0 || !strings.Contains(out.Stdout, "[output truncated") {
		t.Fatalf("got exit=%d len=%d", out.ExitCode, len(out.Stdout))
	}
}

func TestMCPRunCwdAndEnvInherit(t *testing.T) {
	runFixture(t)
	dir := t.TempDir()
	t.Setenv("OMASEAL_RUN_PARENT", "inherited")
	out, _ := decodeRun(t, mcpCall("omaseal_run", runArgs(
		[]string{"sh", "-c", `pwd; echo $OMASEAL_RUN_PARENT`},
		map[string]string{"T": "svc/acct"}, map[string]any{"cwd": dir})))
	real, _ := filepath.EvalSymlinks(dir)
	if !strings.Contains(out.Stdout, real) || !strings.Contains(out.Stdout, "inherited") {
		t.Fatalf("stdout = %q", out.Stdout)
	}
}

func TestMCPRunLockedWaitsThenRuns(t *testing.T) {
	f := newUnlockFixture(t, "ask")
	f.w.promptFn = func(ctx context.Context, title, label, desc string) (string, error) {
		return "right", nil
	}
	setMCPClientName("claude-code")
	resp := mcpCall("omaseal_run", runArgs(
		[]string{"sh", "-c", `printf %s "$TOKEN"`}, map[string]string{"TOKEN": "svc/acct"}, nil))
	out, raw := decodeRun(t, resp)
	if out.Stdout != "***" || strings.Contains(raw, "sekrit") {
		t.Fatalf("got %+v", out)
	}
	if f.calls.Load() < 1 || f.w.prompts.Load() != 1 {
		t.Fatalf("calls=%d prompts=%d", f.calls.Load(), f.w.prompts.Load())
	}
}

func TestMCPRunLogLine(t *testing.T) {
	runFixture(t)
	buf := captureLog(t)
	h := newMCPHarness(t, callMCPTool)
	h.send(initLine("claude-code"))
	h.next()
	h.send(mcpCallLine(1, "omaseal_run", `{"command":["/bin/sh","-c","printf %s \"$A $B\" secretargv"],"env":{"A":"svc/acct","B":"svc/spaced"}}`))
	h.next()
	h.finish()
	log := buf.String()
	if !strings.Contains(log, "mcp omaseal_run svc/acct,svc/spaced") || !strings.Contains(log, "cmd=sh") || !strings.Contains(log, "client=claude-code result=ok") {
		t.Fatalf("log:\n%s", log)
	}
	for _, bad := range []string{"sekrit-value", "padded-secret", "secretargv", "printf"} {
		if strings.Contains(log, bad) {
			t.Fatalf("%q in log:\n%s", bad, log)
		}
	}
}

func TestMCPRunListedWithSchema(t *testing.T) {
	var found map[string]any
	for _, tl := range mcpToolsResult["tools"].([]map[string]any) {
		if tl["name"] == "omaseal_run" {
			found = tl
		}
	}
	if found == nil {
		t.Fatal("omaseal_run not registered")
	}
	b, _ := json.Marshal(found)
	for _, want := range []string{`"command"`, `"env"`, `"cwd"`, `"timeout_s"`, "deliberately encodes"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("schema/description missing %s: %s", want, b)
		}
	}
}
