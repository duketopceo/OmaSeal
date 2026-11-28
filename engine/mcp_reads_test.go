package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// storeTouches counts every call through the store seams.
var storeTouches int

// readsFixture is an open-mode store with agent_reads set to reads. Every
// store seam call increments storeTouches.
func readsFixture(t *testing.T, reads string) *memStore {
	t.Helper()
	cfg, ms := mcpFixture(t)
	storeTouches = 0
	g, e := storeGet, storeExists
	storeGet = func(s, a string) (string, error) { storeTouches++; return g(s, a) }
	storeExists = func(s, a string) (bool, error) { storeTouches++; return e(s, a) }
	t.Cleanup(func() { storeGet, storeExists = g, e })
	writeAgentPolicy(t, cfg, "open", false)
	noUnlockPrompt(t)
	setMCPClientName("claude-code")
	_ = ms.set("svc", "acct", "sekrit-value")
	p, err := loadAgentPolicy()
	if err != nil {
		t.Fatal(err)
	}
	p.AgentReads = reads
	if err := saveAgentPolicy(p); err != nil {
		t.Fatal(err)
	}
	return ms
}

func TestAgentReadsDefaultsToDirect(t *testing.T) {
	mcpFixture(t)
	p, _ := loadAgentPolicy()
	if got := p.agentReadsMode(); got != "direct" {
		t.Fatalf("missing policy reads = %q, want direct", got)
	}
	for _, v := range []string{"", "bogus", "INJECT "} {
		if got := (AgentPolicy{AgentReads: v}).agentReadsMode(); got != "direct" {
			t.Fatalf("invalid %q resolved to %q, want direct", v, got)
		}
	}
	data, _ := json.Marshal(AgentPolicy{Mode: "ask", SessionMinutes: 15})
	if strings.Contains(string(data), "agent_reads") {
		t.Fatalf("default policy must omit agent_reads: %s", data)
	}
}

func TestMCPInjectRefusesGetAndResolveBeforeStore(t *testing.T) {
	ms := readsFixture(t, "inject")
	_ = ms
	storeTouches = 0
	for _, tool := range []string{"omaseal_get", "omaseal_resolve"} {
		resp := mcpCall(tool, map[string]any{"service": "svc", "account": "acct"})
		isErr, txt := mcpIsError(t, resp)
		if !isErr || !strings.Contains(txt, "use_inject") {
			t.Fatalf("%s under inject: isErr=%v text=%q", tool, isErr, txt)
		}
		if !strings.Contains(txt, "omaseal_run") || strings.Contains(txt, "omaseal ") || strings.Contains(txt, "sekrit-value") {
			t.Fatalf("%s message must point at omaseal_run with no shell command: %q", tool, txt)
		}
	}
	// A nonexistent secret gets the same answer: no store access, no existence leak.
	_, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "no", "account": "such"}))
	if !strings.Contains(txt, "use_inject") {
		t.Fatalf("missing secret under inject = %q", txt)
	}
	if storeTouches != 0 {
		t.Fatalf("store touched %d times under inject, want 0", storeTouches)
	}
}

func TestMCPDirectStillReads(t *testing.T) {
	readsFixture(t, "direct")
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
	if isErr || txt != "sekrit-value" {
		t.Fatalf("direct get: isErr=%v text=%q", isErr, txt)
	}
}

func TestMCPRunWorksUnderInject(t *testing.T) {
	readsFixture(t, "inject")
	resp := mcpCall("omaseal_run", runArgs([]string{"sh", "-c", `printf %s "$TOKEN"`},
		map[string]string{"TOKEN": "svc/acct"}, nil))
	out, raw := decodeRun(t, resp)
	if out.ExitCode != 0 || out.Stdout != "***" || strings.Contains(raw, "sekrit-value") {
		t.Fatalf("run under inject: %+v raw=%s", out, raw)
	}
}

func TestSetAgentReadsDirectNeedsPresence(t *testing.T) {
	readsFixture(t, "inject")
	stubPresence(t, false, nil, errNoGUIPrompter)
	err := SetAgentReads(context.Background(), "direct")
	if !errors.Is(err, errNoPresenceMechanism) {
		t.Fatalf("direct without presence = %v, want errNoPresenceMechanism", err)
	}
	if p, _ := loadAgentPolicy(); p.agentReadsMode() != "inject" {
		t.Fatalf("refused change still wrote policy: %+v", p)
	}
	// allow_ungated never bypasses it.
	p, _ := loadAgentPolicy()
	p.AllowUngated = true
	_ = saveAgentPolicy(p)
	if err := SetAgentReads(context.Background(), "direct"); !errors.Is(err, errNoPresenceMechanism) {
		t.Fatalf("allow_ungated must not bypass: %v", err)
	}
}

func TestSetAgentReadsDirectDeniedByUser(t *testing.T) {
	readsFixture(t, "inject")
	stubPresence(t, false, nil, errPromptCancelled)
	if err := SetAgentReads(context.Background(), "direct"); !errors.Is(err, errPresenceDenied) {
		t.Fatalf("declined = %v", err)
	}
	if p, _ := loadAgentPolicy(); p.agentReadsMode() != "inject" {
		t.Fatal("declined change wrote policy")
	}
}

func TestSetAgentReadsDirectWithPresenceSets(t *testing.T) {
	readsFixture(t, "inject")
	stubPresence(t, false, nil, nil)
	if err := SetAgentReads(context.Background(), "direct"); err != nil {
		t.Fatal(err)
	}
	if p, _ := loadAgentPolicy(); p.agentReadsMode() != "direct" {
		t.Fatalf("not direct: %+v", p)
	}
}

func TestSetAgentReadsInjectNeedsNoPresence(t *testing.T) {
	readsFixture(t, "direct")
	stubPresence(t, true, errors.New("must not run"), errors.New("must not run"))
	if err := SetAgentReads(context.Background(), "inject"); err != nil {
		t.Fatalf("inject must not ask for presence: %v", err)
	}
	if p, _ := loadAgentPolicy(); p.agentReadsMode() != "inject" {
		t.Fatal("not inject")
	}
}

func TestSetAgentReadsRejectsInvalid(t *testing.T) {
	readsFixture(t, "direct")
	if err := SetAgentReads(context.Background(), "maybe"); err == nil {
		t.Fatal("invalid value accepted")
	}
}

func TestSetAgentModePreservesAgentReads(t *testing.T) {
	readsFixture(t, "inject")
	if err := SetAgentMode("lock", 0, false); err != nil {
		t.Fatal(err)
	}
	if p, _ := loadAgentPolicy(); p.agentReadsMode() != "inject" {
		t.Fatalf("SetAgentMode clobbered agent_reads: %+v", p)
	}
}

func TestOldAgentJSONLoadsAsDirect(t *testing.T) {
	cfg, _ := mcpFixture(t)
	writeAgentPolicy(t, cfg, "ask", true) // no agent_reads key
	p, err := loadAgentPolicy()
	if err != nil || p.agentReadsMode() != "direct" {
		t.Fatalf("old file: %+v %v", p, err)
	}
}

// The policy binds MCP agents only: the CLI `get` path (Get) is untouched.
type fixedStore struct{ Store }

func (fixedStore) Get(string, string) (string, error) { return "sekrit-value", nil }

func TestCLIGetUnaffectedByInject(t *testing.T) {
	readsFixture(t, "inject")
	old := currentStore
	currentStore = fixedStore{}
	t.Cleanup(func() { currentStore = old })
	v, err := Get("svc", "acct")
	if err != nil || v != "sekrit-value" {
		t.Fatalf("CLI Get under inject = %q, %v", v, err)
	}
}

func TestAgentStatusJSONReportsReads(t *testing.T) {
	readsFixture(t, "inject")
	s, err := agentStatusJSON()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(s), &m)
	if m["agent_reads"] != "inject" {
		t.Fatalf("agent_reads = %v in %s", m["agent_reads"], s)
	}
}
