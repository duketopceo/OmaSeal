package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// mcpFixture redirects every persistence surface into temp dirs:
// XDG_CONFIG_HOME → agent.json + ai-manifest.txt, XDG_RUNTIME_DIR → the
// session file, XDG_STATE_HOME → logs/usage. Combined with mockKeyring the
// whole agent trust stack is exercisable without touching real state.
func mcpFixture(t *testing.T) (cfgDir string, ms *memStore) {
	t.Helper()
	cfgDir = t.TempDir()
	state := t.TempDir()
	resetLogForTest(t)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	t.Setenv("XDG_STATE_HOME", state)
	ms = mockKeyring(t)
	return cfgDir, ms
}

func writeAgentPolicy(t *testing.T, cfgDir, mode string, keepAlive bool) {
	t.Helper()
	dir := filepath.Join(cfgDir, "omaseal")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := AgentPolicy{Mode: mode, SessionMinutes: 15, KeepAlive: keepAlive}
	data, _ := json.Marshal(p)
	if err := os.WriteFile(filepath.Join(dir, "agent.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeManifest(t *testing.T, cfgDir, body string) {
	t.Helper()
	dir := filepath.Join(cfgDir, "omaseal")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ai-manifest.txt"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeSessionExpiryAt writes the fixed-width expiry record at the same
// path agentRuntimeDir resolves, for an arbitrary expiry.
func writeSessionExpiryAt(t *testing.T, expiry time.Time) {
	t.Helper()
	if err := os.MkdirAll(agentRuntimeDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentSessionPath(), []byte(sessionExpiryText(expiry)), 0o600); err != nil {
		t.Fatal(err)
	}
	// A real unlock records its start; keep-alive refuses to renew without it.
	if err := writeSessionStart(agentRuntimeDir(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func mcpCall(name string, args map[string]any) *mcpResponse {
	raw, _ := json.Marshal(args)
	return callMCPTool(mcpToolCall{Name: name, Arguments: raw})
}

// mcpIsError reports whether the tool response is an isError content frame,
// and returns the text for assertion.
func mcpIsError(t *testing.T, resp *mcpResponse) (bool, string) {
	t.Helper()
	if resp.Error != nil {
		return true, resp.Error.Message
	}
	r, ok := resp.Result.(map[string]any)
	if !ok {
		if cr, ok2 := resp.Result.(mcpToolCallResponse); ok2 {
			if len(cr.Content) > 0 {
				if txt, ok3 := cr.Content[0]["text"].(string); ok3 {
					return false, txt
				}
			}
		}
		return false, ""
	}
	txt := ""
	if c, ok := r["content"].([]map[string]any); ok && len(c) > 0 {
		txt, _ = c[0]["text"].(string)
	}
	isErr, _ := r["isError"].(bool)
	return isErr, txt
}

func TestMCPGetLockedModeRefuses(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "lock", false)
	if err := ms.set("svc", "acct", "sekrit"); err != nil {
		t.Fatal(err)
	}
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
	if !isErr || !strings.Contains(txt, "agent_locked") {
		t.Fatalf("lock mode should refuse with agent_locked: %q", txt)
	}
}

func TestMCPGetAskModeNoSessionRefuses(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "ask", false)
	_ = ms.set("svc", "acct", "sekrit")
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
	if !isErr || !strings.Contains(txt, "agent_unauthorized") {
		t.Fatalf("ask without session should refuse: %q", txt)
	}
}

func TestMCPGetAskModeValidSessionAllows(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "ask", false)
	writeSessionExpiryAt(t, time.Now().UTC().Add(10*time.Minute))
	_ = ms.set("svc", "acct", "sekrit")
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
	if isErr {
		t.Fatalf("valid session should allow: %q", txt)
	}
	if txt != "sekrit" {
		t.Fatalf("expected secret payload, got %q", txt)
	}
}

func TestMCPGetExpiredSessionRefuses(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "ask", false)
	writeSessionExpiryAt(t, time.Now().UTC().Add(-time.Minute))
	_ = ms.set("svc", "acct", "sekrit")
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
	if !isErr {
		t.Fatalf("expired session should refuse: %q", txt)
	}
}

func TestMCPGetOpenModeAllows(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	_ = ms.set("svc", "acct", "sekrit")
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
	if isErr {
		t.Fatalf("open mode should allow: %q", txt)
	}
}

func TestMCPManifestDenyRefusesEvenInOpenMode(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "DENY bank/*\n")
	_ = ms.set("bank", "root", "sekrit")
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "bank", "account": "root"}))
	if !isErr || !strings.Contains(txt, "manifest_denied") {
		t.Fatalf("DENY should refuse with manifest_denied: %q", txt)
	}
}

func TestMCPManifestAskNeedsSessionEvenInOpenMode(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "ASK api/*\n")
	_ = ms.set("api", "key", "sekrit")
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "api", "account": "key"}))
	if !isErr || !strings.Contains(txt, "agent_unauthorized") {
		t.Fatalf("manifest ASK should require a session: %q", txt)
	}
	writeSessionExpiryAt(t, time.Now().UTC().Add(10*time.Minute))
	isErr, _ = mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "api", "account": "key"}))
	if isErr {
		t.Fatal("manifest ASK with live session should allow")
	}
}

func TestMCPManifestUnreadableFailsClosed(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	// A directory at the manifest path makes ReadFile fail — the gate must
	// refuse rather than skip checks it cannot evaluate.
	dir := filepath.Join(cfg, "omaseal")
	if err := os.MkdirAll(filepath.Join(dir, "ai-manifest.txt"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = ms.set("svc", "acct", "sekrit")
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
	if !isErr || !strings.Contains(txt, "manifest_error") {
		t.Fatalf("unreadable manifest should refuse with manifest_error: %q", txt)
	}
}

func TestMCPStatusUngatedUnderLock(t *testing.T) {
	cfg, _ := mcpFixture(t)
	writeAgentPolicy(t, cfg, "lock", false)
	isErr, txt := mcpIsError(t, mcpCall("omaseal_status", nil))
	if isErr {
		t.Fatalf("status must stay readable under lock: %q", txt)
	}
}

func TestMCPSessionKeepaliveRenews(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "ask", true) // keepalive on
	near := time.Now().UTC().Add(30 * time.Second)
	writeSessionExpiryAt(t, near)
	_ = ms.set("svc", "acct", "sekrit")
	if isErr, _ := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"})); isErr {
		t.Fatal("live session should allow")
	}
	expiry, ok := readSessionExpiry()
	if !ok {
		t.Fatal("session file missing after keepalive access")
	}
	if !expiry.After(near.Add(10 * time.Minute)) {
		t.Fatalf("keepalive should slide expiry forward, got %v (was %v)", expiry, near)
	}
}

func TestMCPSessionRevokedMidWindow(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "ask", false)
	writeSessionExpiryAt(t, time.Now().UTC().Add(10*time.Minute))
	_ = ms.set("svc", "acct", "sekrit")
	if err := clearAgentSession(); err != nil {
		t.Fatal(err)
	}
	isErr, txt := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
	if !isErr {
		t.Fatalf("revoked session should refuse: %q", txt)
	}
}

func TestMCPUnknownTool(t *testing.T) {
	_, _ = mcpFixture(t)
	resp := mcpCall("omaseal_bogus", nil)
	if resp.Error == nil || !strings.Contains(resp.Error.Message, "unknown tool") {
		t.Fatalf("unknown tool should error: %+v", resp)
	}
}

func TestSessionGarbageContentDenied(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "ask", false)
	if err := os.MkdirAll(agentRuntimeDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentSessionPath(), []byte("not-a-timestamp"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = ms.set("svc", "acct", "sekrit")
	isErr, _ := mcpIsError(t, mcpCall("omaseal_get", map[string]any{"service": "svc", "account": "acct"}))
	if !isErr {
		t.Fatal("garbage session file must be treated as no session")
	}
}

func TestRenewCannotResurrectRevokedSession(t *testing.T) {
	// renewSessionExpiry opens O_WRONLY without O_CREATE — a session revoked
	// mid-operation must not come back via a keepalive write.
	_, _ = mcpFixture(t)
	if err := renewSessionExpiry(time.Now().UTC().Add(time.Hour)); err == nil {
		t.Fatal("renew on a missing session file must fail")
	}
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("renew resurrected a revoked session")
	}
}

func TestMCPManifestDeniesPayloadAmbiguousSlash(t *testing.T) {
	// A payload "a/b/c" is ambiguous (a/b,c) or (a,b/c) — a DENY on either
	// decomposition hides it.
	cfg, _ := mcpFixture(t)
	writeManifest(t, cfg, "DENY a/*\n")
	m, err := LoadManifest()
	if err != nil || m == nil {
		t.Fatalf("manifest load: %v", err)
	}
	if !manifestDeniesPayload(m, "a/b/c") {
		t.Fatal("DENY a/* should hide payload a/b/c")
	}
	if manifestDeniesPayload(m, "x/y/z") {
		t.Fatal("unrelated payload should not be hidden")
	}
	if !manifestDeniesPayload(m, statKey("a", "b/c")) {
		t.Fatal("DENY a/* should hide canonical key with slash in account")
	}
	if manifestDeniesPayload(m, statKey("x/y", "z")) {
		t.Fatal("unrelated canonical key should not be hidden")
	}
	writeManifest(t, cfg, "DENY a/b/*\n")
	m, err = LoadManifest()
	if err != nil || m == nil {
		t.Fatalf("manifest reload: %v", err)
	}
	if !manifestDeniesPayload(m, statKey("a/b", "c")) {
		t.Fatal("DENY a/b/* should hide canonical key for service a/b")
	}
}

func TestMCPListHidesDeniedEntries(t *testing.T) {
	cfg, _ := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "DENY bank/*\n")
	old := listItems
	listItems = func(svc, sort string) ([]Item, error) {
		return []Item{
			{Service: "bank", Account: "root"},
			{Service: "api", Account: "key"},
		}, nil
	}
	t.Cleanup(func() { listItems = old })

	isErr, txt := mcpIsError(t, mcpCall("omaseal_list", map[string]any{}))
	if isErr {
		t.Fatalf("list should succeed: %q", txt)
	}
	if strings.Contains(txt, "bank") {
		t.Fatalf("DENY'd entry leaked into agent list: %q", txt)
	}
	if !strings.Contains(txt, "api") {
		t.Fatalf("allowed entry missing: %q", txt)
	}
}

func TestMCPStatsHidesDeniedPayloads(t *testing.T) {
	cfg, _ := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "DENY bank/*\n")
	WriteLog("access bank/root")
	WriteLog("access api/key")

	isErr, txt := mcpIsError(t, mcpCall("omaseal_stats", map[string]any{}))
	if isErr {
		t.Fatalf("stats should succeed: %q", txt)
	}
	if strings.Contains(txt, "bank") {
		t.Fatalf("DENY'd name leaked into stats payload: %q", txt)
	}
}

func TestMCPSetPayloadCannotWriteDeniedName(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "DENY bank/*\n")
	isErr, txt := mcpIsError(t, mcpCall("omaseal_set", map[string]any{"service": "bank", "account": "x", "secret": "v"}))
	if !isErr || !strings.Contains(txt, "manifest_denied") {
		t.Fatalf("set into DENY should refuse: %q", txt)
	}
	if _, err := ms.get("bank", "x"); err == nil {
		t.Fatal("denied set must not write")
	}
}

// ── U4: omaseal_test / omaseal_test_all (KTD4 policy + KTD5 bounded bulk) ──

// mcpTestAllFixture stands up a bulk-test-capable environment: a fake store
// whose List enumerates the items map (real label enrichment runs), a temp
// config dir for policy/manifest, a temp runtime dir for the agent session,
// and an unlocked session file when armed.
func mcpTestAllFixture(t *testing.T, items map[string]string) (fs *cliFakeStore, cfg string) {
	t.Helper()
	fs = bulkFixture(t, items)
	cfg = os.Getenv("XDG_CONFIG_HOME")
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	resetLogForTest(t)
	return fs, cfg
}

func TestMCPTestVerdictJSON(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	_ = ms.set("svc", "acct", "sk-or-v1-key")
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test", map[string]any{"service": "svc", "account": "acct"}))
	if isErr {
		t.Fatalf("omaseal_test failed: %q", txt)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(txt), &v); err != nil {
		t.Fatalf("verdict is not JSON: %q", txt)
	}
	if v["verdict"] != "valid" || v["provider"] != "openrouter" {
		t.Fatalf("bad verdict payload: %v", v)
	}
	for _, k := range []string{"verdict", "provider", "tested_at"} {
		if _, ok := v[k]; !ok {
			t.Fatalf("verdict missing %q: %v", k, v)
		}
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("egress hits=%d, want 1", atomic.LoadInt64(hits))
	}

	// A second call inside the freshness TTL must serve the persisted
	// verdict with cached:true and zero egress.
	isErr, txt = mcpIsError(t, mcpCall("omaseal_test", map[string]any{"service": "svc", "account": "acct"}))
	if isErr {
		t.Fatalf("cached omaseal_test failed: %q", txt)
	}
	if err := json.Unmarshal([]byte(txt), &v); err != nil {
		t.Fatalf("cached verdict not JSON: %q", txt)
	}
	if v["verdict"] != "valid" || v["cached"] != true {
		t.Fatalf("cached verdict = %v, want valid+cached", v)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("cached call re-egressed: hits=%d", atomic.LoadInt64(hits))
	}
}

// A provider body that echoes the Authorization header must never surface:
// verdict payloads carry reason enums, not provider text.
func TestMCPTestNeverLeaksKey(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	resetTestPace(t)
	const key = "sk-or-v1-reflected-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fmt.Fprintf(w, `{"error":"upstream failed for %s"}`, r.Header.Get("Authorization"))
	}))
	t.Cleanup(srv.Close)
	pointProvider(t, "openrouter", srv.URL)
	_ = ms.set("svc", "acct", key)
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test", map[string]any{"service": "svc", "account": "acct"}))
	if isErr {
		t.Fatalf("omaseal_test failed: %q", txt)
	}
	if strings.Contains(txt, "reflected-secret") || strings.Contains(txt, key) {
		t.Fatalf("key material leaked into omaseal_test payload: %q", txt)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(txt), &v); err != nil {
		t.Fatalf("verdict not JSON: %q", txt)
	}
	if v["verdict"] != "could_not_test" || v["reason_class"] != "provider_error" {
		t.Fatalf("verdict = %v, want could_not_test/provider_error", v)
	}
}

func TestMCPTestManifestDenyRefuses(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "DENY bank/*\n")
	resetTestPace(t)
	n := countEgress(t)
	SetLogOutput()
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	_ = ms.set("bank", "root", "sk-or-v1-x")
	labelItem(t, "bank", "root", ItemLabels{Type: "api-key", Provider: "openrouter"})

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test", map[string]any{"service": "bank", "account": "root"}))
	if !isErr || !strings.Contains(txt, "manifest_denied") {
		t.Fatalf("DENY item test should refuse with manifest_denied: %q", txt)
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("denied test egressed %d times", atomic.LoadInt64(n))
	}
	// A refused attempt must not write a fake access line.
	if logText := readLogText(t); strings.Contains(logText, "access bank/root") {
		t.Fatalf("refused test logged an access line:\n%s", logText)
	}
}

// KTD4 waiver: an unlisted item falls back to manifest ASK, but a single
// test proceeds without a session prompt — the store lock is the gate.
func TestMCPTestUnlistedFallbackAskAllowed(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "DENY bank/*\n")
	resetTestPace(t)
	srv, _, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	_ = ms.set("api", "key", "sk-or-v1-x")
	labelItem(t, "api", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	// No session file minted — an ASK-policy test must not need one.

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test", map[string]any{"service": "api", "account": "key"}))
	if isErr {
		t.Fatalf("ASK-policy single test should proceed without a session: %q", txt)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(txt), &v); err != nil || v["verdict"] != "valid" {
		t.Fatalf("verdict = %v err=%v, want valid", v, err)
	}
}

func TestMCPTestGlobalLockRefuses(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "lock", false)
	resetTestPace(t)
	n := countEgress(t)
	_ = ms.set("svc", "acct", "sk-or-v1-x")
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	for _, tool := range []string{"omaseal_test", "omaseal_test_all"} {
		isErr, txt := mcpIsError(t, mcpCall(tool, map[string]any{"service": "svc", "account": "acct"}))
		if !isErr || !strings.Contains(txt, "agent_locked") {
			t.Fatalf("%s under lock mode should refuse with agent_locked: %q", tool, txt)
		}
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("locked mode egressed %d times", atomic.LoadInt64(n))
	}
}

func TestMCPTestLockedStoreCodes(t *testing.T) {
	cfg, _ := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	resetTestPace(t)
	n := countEgress(t)
	old := storeGet
	storeGet = func(_, _ string) (string, error) { return "", errNativeLocked }
	t.Cleanup(func() { storeGet = old })
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test", map[string]any{"service": "svc", "account": "acct"}))
	if !isErr || !strings.Contains(txt, "locked") {
		t.Fatalf("locked store should surface code locked: %q", txt)
	}

	// An unreachable login session must report session_unreachable instead.
	oldEnv := sessionEnv
	sessionEnv = sessionEnvState{runtimeDir: sessionEnvUnreachable}
	defer func() { sessionEnv = oldEnv }()
	isErr, txt = mcpIsError(t, mcpCall("omaseal_test", map[string]any{"service": "svc", "account": "acct"}))
	if !isErr || !strings.Contains(txt, "session_unreachable") {
		t.Fatalf("unreachable session should surface session_unreachable: %q", txt)
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("locked store egressed %d times", atomic.LoadInt64(n))
	}
}

// R14/KTD4: the bulk sweep requires an unlocked agent session — one
// verdict's existence side-channel is not a thousand's.
func TestMCPTestAllNeedsUnlockedSession(t *testing.T) {
	fs, cfg := mcpTestAllFixture(t, map[string]string{"gh/a": "ghp_a"})
	writeAgentPolicy(t, cfg, "ask", false)
	resetTestPace(t)
	n := countEgress(t)
	srv, _, _ := apiKeyServer(t, 200, `{}`)
	pointProvider(t, "github", srv.URL)
	labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})
	_ = fs

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test_all", map[string]any{}))
	if !isErr || !strings.Contains(txt, "agent_unauthorized") {
		t.Fatalf("test_all without a session should refuse agent_unauthorized: %q", txt)
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("sessionless test_all egressed %d times", atomic.LoadInt64(n))
	}

	// With a live session the sweep runs.
	writeSessionExpiryAt(t, time.Now().UTC().Add(10*time.Minute))
	isErr, txt = mcpIsError(t, mcpCall("omaseal_test_all", map[string]any{}))
	if isErr {
		t.Fatalf("test_all with session should run: %q", txt)
	}
	var s testAllSummary
	if err := json.Unmarshal([]byte(txt), &s); err != nil {
		t.Fatalf("summary not JSON: %q", txt)
	}
	if s.Completed != 1 || s.Total != 1 || s.Interrupted || s.CountsByVerdict["valid"] != 1 {
		t.Fatalf("summary = %+v", s)
	}

	// Open mode is itself the agent-access grant — no session file ever
	// exists there, so the mode carries the gate (KTD4 mode-aware).
	if err := wipeAgentSession(); err != nil {
		t.Fatal(err)
	}
	writeAgentPolicy(t, cfg, "open", false)
	isErr, txt = mcpIsError(t, mcpCall("omaseal_test_all", map[string]any{}))
	if isErr {
		t.Fatalf("open-mode test_all should run without a session: %q", txt)
	}
}

// Bulk enumeration excludes manifest-DENY rows entirely (R11) — a denied
// item is neither tested nor counted.
func TestMCPTestAllExcludesDenied(t *testing.T) {
	_, cfg := mcpTestAllFixture(t, map[string]string{"api/key": "sk-or-v1-x", "bank/root": "sk-or-v1-y"})
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "DENY bank/*\n")
	writeSessionExpiryAt(t, time.Now().UTC().Add(10*time.Minute))
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	labelItem(t, "api", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	labelItem(t, "bank", "root", ItemLabels{Type: "api-key", Provider: "openrouter"})

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test_all", map[string]any{}))
	if isErr {
		t.Fatalf("test_all failed: %q", txt)
	}
	if strings.Contains(txt, "bank") {
		t.Fatalf("DENY item leaked into bulk output: %q", txt)
	}
	var s testAllSummary
	if err := json.Unmarshal([]byte(txt), &s); err != nil {
		t.Fatalf("summary not JSON: %q", txt)
	}
	if s.Total != 1 || s.Completed != 1 || s.CountsByVerdict["valid"] != 1 {
		t.Fatalf("summary = %+v, want 1/1 valid", s)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("egress hits = %d, want exactly 1 (denied never egresses)", atomic.LoadInt64(hits))
	}
}

func TestMCPTestAllProviderFilter(t *testing.T) {
	_, cfg := mcpTestAllFixture(t, map[string]string{"gh/a": "ghp_a", "or/b": "sk-or-v1-b"})
	writeAgentPolicy(t, cfg, "open", false)
	writeSessionExpiryAt(t, time.Now().UTC().Add(10*time.Minute))
	resetTestPace(t)
	ghSrv, ghHits, _ := apiKeyServer(t, 200, `{}`)
	orSrv, orHits, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "github", ghSrv.URL)
	pointProvider(t, "openrouter", orSrv.URL)
	labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})
	labelItem(t, "or", "b", ItemLabels{Type: "api-key", Provider: "openrouter"})

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test_all", map[string]any{"provider": "github"}))
	if isErr {
		t.Fatalf("test_all failed: %q", txt)
	}
	var s testAllSummary
	if err := json.Unmarshal([]byte(txt), &s); err != nil {
		t.Fatalf("summary not JSON: %q", txt)
	}
	if s.Total != 1 || s.Completed != 1 {
		t.Fatalf("provider filter summary = %+v, want total 1", s)
	}
	if atomic.LoadInt64(ghHits) != 1 || atomic.LoadInt64(orHits) != 0 {
		t.Fatalf("provider filter egress: gh=%d or=%d, want 1 and 0",
			atomic.LoadInt64(ghHits), atomic.LoadInt64(orHits))
	}
}

// A mid-run store lock stops the sweep: already-completed verdicts stay
// persisted and the summary reports interrupted (KTD5).
func TestMCPTestAllPartialInterrupted(t *testing.T) {
	fs, cfg := mcpTestAllFixture(t, map[string]string{
		"a/one": "ghp_1", "b/two": "ghp_2", "c/three": "ghp_3",
	})
	writeAgentPolicy(t, cfg, "open", false)
	writeSessionExpiryAt(t, time.Now().UTC().Add(10*time.Minute))
	resetTestPace(t)
	srv, _, _ := apiKeyServer(t, 200, `{}`)
	pointProvider(t, "github", srv.URL)
	labelItem(t, "a", "one", ItemLabels{Type: "api-key", Provider: "github"})
	labelItem(t, "b", "two", ItemLabels{Type: "api-key", Provider: "github"})
	labelItem(t, "c", "three", ItemLabels{Type: "api-key", Provider: "github"})
	_ = fs

	// a/one starts before the store re-locks, so its initial read and its
	// post-egress verification read succeed. Other workers wait for that
	// first read before hitting the locked store, making "one completes"
	// deterministic regardless of goroutine scheduling.
	aOneStarted := make(chan struct{})
	var aOneStartOnce sync.Once
	var aOneReads int64
	old := storeGet
	storeGet = func(svc, acct string) (string, error) {
		if svc == "a" && acct == "one" {
			aOneStartOnce.Do(func() { close(aOneStarted) })
			if atomic.AddInt64(&aOneReads, 1) <= 2 {
				return fs.Get(svc, acct)
			}
			return "", errNativeLocked
		}
		<-aOneStarted
		return "", errNativeLocked
	}
	t.Cleanup(func() { storeGet = old })

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test_all", map[string]any{}))
	if isErr {
		t.Fatalf("partial run should still return a summary: %q", txt)
	}
	var s testAllSummary
	if err := json.Unmarshal([]byte(txt), &s); err != nil {
		t.Fatalf("summary not JSON: %q", txt)
	}
	if !s.Interrupted {
		t.Fatalf("mid-run lock must report interrupted: %+v", s)
	}
	if s.Completed != 1 || s.Total != 3 {
		t.Fatalf("summary = %+v, want completed 1 of 3", s)
	}
	persisted, err := loadTestResults()
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted) != 1 {
		t.Fatalf("persisted verdicts = %d, want the completed one", len(persisted))
	}
}

// A locked store from the start surfaces the lock code, not a zero-work
// summary — and nothing egresses.
func TestMCPTestAllLockedStore(t *testing.T) {
	_, cfg := mcpTestAllFixture(t, map[string]string{"gh/a": "ghp_a"})
	writeAgentPolicy(t, cfg, "open", false)
	writeSessionExpiryAt(t, time.Now().UTC().Add(10*time.Minute))
	resetTestPace(t)
	n := countEgress(t)
	old := storeGet
	storeGet = func(_, _ string) (string, error) { return "", errNativeLocked }
	t.Cleanup(func() { storeGet = old })
	labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test_all", map[string]any{}))
	if !isErr || !strings.Contains(txt, "locked") {
		t.Fatalf("locked store should surface the lock code: %q", txt)
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("locked store egressed %d times", atomic.LoadInt64(n))
	}
}

// Keep-alive slides the unlock window at most once per call — a paced bulk
// run must not renew per item (KTD5).
func TestMCPTestAllRenewsSessionOnce(t *testing.T) {
	_, cfg := mcpTestAllFixture(t, map[string]string{
		"a/one": "ghp_1", "b/two": "ghp_2", "c/three": "ghp_3",
	})
	writeAgentPolicy(t, cfg, "ask", true) // keep-alive on
	resetTestPace(t)
	srv, _, _ := apiKeyServer(t, 200, `{}`)
	pointProvider(t, "github", srv.URL)
	labelItem(t, "a", "one", ItemLabels{Type: "api-key", Provider: "github"})
	labelItem(t, "b", "two", ItemLabels{Type: "api-key", Provider: "github"})
	labelItem(t, "c", "three", ItemLabels{Type: "api-key", Provider: "github"})

	base := time.Now().UTC()
	writeSessionExpiryAt(t, base.Add(30*time.Second))

	var mu sync.Mutex
	var readings []time.Time
	oldNow := agentNow
	agentNow = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		n := base.Add(time.Duration(len(readings)) * time.Second)
		readings = append(readings, n)
		return n
	}
	t.Cleanup(func() { agentNow = oldNow })

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test_all", map[string]any{}))
	if isErr {
		t.Fatalf("test_all failed: %q", txt)
	}
	expiry, ok := readSessionExpiry()
	if !ok {
		t.Fatal("session file missing after bulk run")
	}
	// readings[0] is the gate's freshness check, readings[1] the renewal's
	// `now`. If any per-item check renewed again, the stored expiry would
	// sit further out than readings[1]+window.
	if want := readings[1].Add(15 * time.Minute).Unix(); expiry.Unix() != want {
		t.Fatalf("expiry = %d, want %d (renewed once at the gate)", expiry.Unix(), want)
	}
	if len(readings) != 3 {
		t.Fatalf("agentNow called %d times, want 3 (gate check + renewal + bulk gate)", len(readings))
	}
}

// omaseal_list carries the cached verdict on tested items, DENY-filtered.
func TestMCPListShowsLastTestFields(t *testing.T) {
	_, cfg := mcpTestAllFixture(t, map[string]string{"api/key": "sk-or-v1-x", "bank/root": "sk-or-v1-y"})
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "DENY bank/*\n")
	// Unlisted items are fallback-ASK; KTD4b hides their verdicts until an
	// agent session is active — mint one so the fields surface.
	writeSessionExpiryAt(t, time.Now().UTC().Add(10*time.Minute))
	labelItem(t, "api", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	labelItem(t, "bank", "root", ItemLabels{Type: "api-key", Provider: "openrouter"})
	if err := saveTestResult("api", "key", TestResult{
		Verdict: "valid", Provider: "openrouter", TestedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveTestResult("bank", "root", TestResult{
		Verdict: "invalid", Provider: "openrouter", TestedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	isErr, txt := mcpIsError(t, mcpCall("omaseal_list", map[string]any{}))
	if isErr {
		t.Fatalf("list failed: %q", txt)
	}
	if strings.Contains(txt, "bank") {
		t.Fatalf("DENY item leaked into list: %q", txt)
	}
	if !strings.Contains(txt, "last_test_verdict") || !strings.Contains(txt, "valid") {
		t.Fatalf("tested item verdict missing from list: %q", txt)
	}
}

// op=test access lines parse under accessLogRe and stay hidden for DENY
// items in omaseal_stats — verification reads are not disclosures.
func TestMCPStatsHidesDeniedTestLines(t *testing.T) {
	cfg, _ := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	writeManifest(t, cfg, "DENY bank/*\n")
	SetLogOutput()
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	WriteLog("access bank/root caller=mcp op=test")
	WriteLog("access api/key caller=mcp op=test")

	isErr, txt := mcpIsError(t, mcpCall("omaseal_stats", map[string]any{}))
	if isErr {
		t.Fatalf("stats failed: %q", txt)
	}
	if strings.Contains(txt, "bank") {
		t.Fatalf("DENY item's test line leaked into stats: %q", txt)
	}
	if !strings.Contains(txt, "api") {
		t.Fatalf("allowed item's test line missing from stats: %q", txt)
	}
}
