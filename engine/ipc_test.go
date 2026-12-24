package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

// memStore is an in-memory Get/Set/Delete triple for the storeGet/
// storeSet/storeDelete seams — the real implementations speak DBus directly,
// so keyring.MockInit alone cannot intercept them. err forces a backend
// failure on every op.
type memStore struct {
	m   map[string]string
	err error
}

func memKey(svc, acct string) string { return svc + "\x00" + acct }

func (s *memStore) get(svc, acct string) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	v, ok := s.m[memKey(svc, acct)]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}

func (s *memStore) set(svc, acct, v string) error {
	if s.err != nil {
		return s.err
	}
	s.m[memKey(svc, acct)] = v
	return nil
}

func (s *memStore) del(svc, acct string) error {
	if s.err != nil {
		return s.err
	}
	delete(s.m, memKey(svc, acct))
	return nil
}

// mockKeyring installs an empty in-memory store behind the store seams and
// redirects state-dir writes to a temp dir.
func mockKeyring(t *testing.T) *memStore {
	t.Helper()
	ms := &memStore{m: map[string]string{}}
	oldG, oldS, oldD := storeGet, storeSet, storeDelete
	storeGet, storeSet, storeDelete = ms.get, ms.set, ms.del
	t.Cleanup(func() { storeGet, storeSet, storeDelete = oldG, oldS, oldD })
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	return ms
}

// stubTTY drives the piped-secret check both ways.
func stubTTY(t *testing.T, tty bool) {
	t.Helper()
	old := stdinIsTTY
	stdinIsTTY = func() bool { return tty }
	t.Cleanup(func() { stdinIsTTY = old })
}

func TestIPCPing(t *testing.T) {
	resp, code := ipcDispatch("ping", `{}`, nil)
	if code != 0 || resp.OK != "pong" {
		t.Fatalf("ping: code=%d resp=%+v", code, resp)
	}
}

func TestIPCUnknownMethod(t *testing.T) {
	resp, code := ipcDispatch("bogus", `{}`, nil)
	if code != 1 || resp.Code != "unknown_method" {
		t.Fatalf("unknown method: code=%d resp=%+v", code, resp)
	}
	if !strings.Contains(resp.Error, "bogus") {
		t.Fatalf("error should name the method: %q", resp.Error)
	}
}

func TestIPCInvalidJSON(t *testing.T) {
	for _, m := range []string{"get", "set", "del", "resolve", "test"} {
		resp, code := ipcDispatch(m, `{not json`, nil)
		if code != 1 || resp.Code != "invalid_json" {
			t.Fatalf("%s: code=%d resp=%+v", m, code, resp)
		}
	}
}

func TestIPCSetGetDelRoundTrip(t *testing.T) {
	mockKeyring(t)
	stubTTY(t, false)

	resp, code := ipcDispatch("set", `{"service":"svc","account":"acct"}`, strings.NewReader("sekrit\n"))
	if code != 0 || resp.OK != "ok" {
		t.Fatalf("set: code=%d resp=%+v", code, resp)
	}

	resp, code = ipcDispatch("get", `{"service":"svc","account":"acct"}`, nil)
	if code != 0 || resp.Secret != "sekrit" {
		t.Fatalf("get: code=%d secret=%q", code, resp.Secret)
	}

	resp, code = ipcDispatch("del", `{"service":"svc","account":"acct"}`, nil)
	if code != 0 {
		t.Fatalf("del: code=%d resp=%+v", code, resp)
	}

	resp, code = ipcDispatch("get", `{"service":"svc","account":"acct"}`, nil)
	if code != 1 || resp.Code == "" {
		t.Fatalf("get after del should fail with a code: %+v", resp)
	}
	if strings.Contains(resp.Error, "sekrit") || strings.Contains(resp.Help, "sekrit") {
		t.Fatal("secret value leaked into error fields")
	}
}

func TestIPCGetOmasealRef(t *testing.T) {
	ms := mockKeyring(t)
	if err := ms.set("svc", "nested/acct", "v2"); err != nil {
		t.Fatal(err)
	}
	resp, code := ipcDispatch("get", `{"service":"omaseal://svc/nested/acct"}`, nil)
	if code != 0 || resp.Secret != "v2" {
		t.Fatalf("ref form: code=%d resp=%+v", code, resp)
	}
}

func TestIPCSetRejectsTTYStdin(t *testing.T) {
	mockKeyring(t)
	stubTTY(t, true)
	resp, code := ipcDispatch("set", `{"service":"svc","account":"a"}`, nil)
	if code != 1 || resp.Code != "invalid_secret" {
		t.Fatalf("tty stdin should refuse: code=%d resp=%+v", code, resp)
	}
}

func TestIPCSetRejectsEmptySecret(t *testing.T) {
	mockKeyring(t)
	stubTTY(t, false)
	resp, code := ipcDispatch("set", `{"service":"svc","account":"a"}`, strings.NewReader(""))
	if code != 1 || resp.Code != "invalid_secret" {
		t.Fatalf("empty secret should refuse: code=%d resp=%+v", code, resp)
	}
}

func TestIPCSetRejectsBadNames(t *testing.T) {
	mockKeyring(t)
	stubTTY(t, false)
	resp, code := ipcDispatch("set", `{"service":"bad name","account":"a"}`, strings.NewReader("x"))
	if code != 1 {
		t.Fatalf("whitespace service name should refuse on write path: %+v", resp)
	}
}

func TestIPCListPassesServiceAndSort(t *testing.T) {
	// List() speaks DBus directly (provider mock can't intercept it), so the
	// IPC contract tested here is plumbing: service filter and sort args
	// reach listWithUsage intact, items pass through.
	var gotSvc, gotSort string
	old := listItems
	listItems = func(svc, sort string) ([]Item, error) {
		gotSvc, gotSort = svc, sort
		return []Item{{Service: svc, Account: "a"}}, nil
	}
	t.Cleanup(func() { listItems = old })

	resp, code := ipcDispatch("list", `{"service":"svc","sort":"used"}`, nil)
	if code != 0 || len(resp.Items) != 1 {
		t.Fatalf("list: code=%d items=%v", code, resp.Items)
	}
	if gotSvc != "svc" || gotSort != "used" {
		t.Fatalf("args not forwarded: svc=%q sort=%q", gotSvc, gotSort)
	}
}

func TestIPCStatsShape(t *testing.T) {
	mockKeyring(t)
	resp, code := ipcDispatch("stats", `{}`, nil)
	// With an empty analytics store the report may error or come back empty —
	// the contract being pinned is that the dispatch handles both without
	// panicking and carries a typed code on failure.
	if code != 0 && resp.Code == "" {
		t.Fatalf("stats failure must carry a code: %+v", resp)
	}
}

func TestIPCResolveLocalHit(t *testing.T) {
	ms := mockKeyring(t)
	_ = ms.set("svc", "acct", "resolved-value")
	resp, code := ipcDispatch("resolve", `{"service":"svc","account":"acct"}`, nil)
	if code != 0 || resp.Secret != "resolved-value" {
		t.Fatalf("resolve local hit: code=%d resp=%+v", code, resp)
	}
}

func TestIPCIsManifestIndependent(t *testing.T) {
	// Pinned contract: IPC is the trusted-plugin channel (bar panel, shell
	// helpers) and does NOT consult the AI manifest — same-uid callers can
	// always read Secret Service directly, so filtering here would be
	// cosmetic. If IPC ever gains manifest enforcement, this test is the
	// decision point to revisit.
	mockKeyring(t)
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	cfg := filepath.Join(dir, "omaseal")
	if err := os.MkdirAll(cfg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg, "ai-manifest.txt"), []byte("DENY svc/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := storeSet("svc", "acct", "v"); err != nil {
		t.Fatal(err)
	}
	resp, code := ipcDispatch("get", `{"service":"svc","account":"acct"}`, nil)
	if code != 0 || resp.Secret != "v" {
		t.Fatalf("IPC must ignore manifest DENY (trusted-plugin channel): %+v", resp)
	}
}

// --- ipc test verb (U5) ------------------------------------------------------
//
// IPC `test` runs the same verdict-only engine path as the CLI/MCP but over
// the trusted channel. Per KTD4 it is one tier stricter than other IPC
// reads: manifest DENY refuses (a verdict leaks key existence/validity),
// while ASK is waived — the store lock is the gate.

func TestIPCTestVerdictFields(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	srv, hits, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	resp, code := ipcDispatch("test", `{"service":"svc","account":"acct"}`, nil)
	if code != 0 || resp.OK != "ok" {
		t.Fatalf("test: code=%d resp=%+v", code, resp)
	}
	if resp.Verdict != "valid" || resp.Provider != "openrouter" {
		t.Fatalf("verdict fields: %+v", resp)
	}
	if resp.TestResult == nil || resp.TestedAt.IsZero() {
		t.Fatal("TestedAt unset")
	}
	if resp.Secret != "" {
		t.Fatal("test must never return secret material")
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("egress hits=%d", atomic.LoadInt64(hits))
	}

	// A repeat inside the freshness TTL serves the persisted verdict cached.
	resp, code = ipcDispatch("test", `{"service":"svc","account":"acct"}`, nil)
	if code != 0 || !resp.Cached || resp.Verdict != "valid" {
		t.Fatalf("cached verdict: code=%d resp=%+v", code, resp)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("cached test re-egressed: hits=%d", atomic.LoadInt64(hits))
	}
}

func TestIPCTestErrorNoSecretLeak(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	const key = "sk-or-v1-ipcsecret"
	if err := ms.set("svc", "acct", key); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})
	// Force a store-level failure — errors carry Error/Code, never the key.
	old := storeGet
	storeGet = func(_, _ string) (string, error) { return "", errNativeLocked }
	t.Cleanup(func() { storeGet = old })

	resp, code := ipcDispatch("test", `{"service":"svc","account":"acct"}`, nil)
	if code != 1 || resp.Code != "locked" {
		t.Fatalf("locked store: code=%d resp=%+v", code, resp)
	}
	if resp.Secret != "" || resp.TestResult != nil {
		t.Fatalf("failed test must not carry verdict/secret fields: %+v", resp)
	}
	if strings.Contains(resp.Error, key) || strings.Contains(resp.Help, key) {
		t.Fatal("secret value leaked into error fields")
	}
}

// An SSH/headless shell with no reachable runtime dir must report
// session_unreachable — a misleading `locked` sends the user to unlock a
// store that is already unlocked in the desktop session.
func TestIPCTestSessionUnreachableNotLocked(t *testing.T) {
	mockKeyring(t)
	resetTestPace(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	old := storeGet
	storeGet = func(_, _ string) (string, error) { return "", errNativeLocked }
	t.Cleanup(func() { storeGet = old })
	oldEnv := sessionEnv
	sessionEnv = sessionEnvState{runtimeDir: sessionEnvUnreachable}
	t.Cleanup(func() { sessionEnv = oldEnv })
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	resp, code := ipcDispatch("test", `{"service":"svc","account":"acct"}`, nil)
	if code != 1 || resp.Code != "session_unreachable" {
		t.Fatalf("unreachable session must not report locked: code=%d resp=%+v", code, resp)
	}
}

func TestIPCTestProviderUnsupported(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	n := countEgress(t)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "madeup"})

	resp, code := ipcDispatch("test", `{"service":"svc","account":"acct"}`, nil)
	if code != 0 || resp.Verdict != "could_not_test" || resp.ReasonClass != "provider_unsupported" {
		t.Fatalf("unknown provider: code=%d resp=%+v", code, resp)
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("provider_unsupported egressed %d times", atomic.LoadInt64(n))
	}
}

// KTD4: test is a new capability class — IPC honors manifest DENY even
// though the channel is otherwise manifest-independent (egress, not a read).
func TestIPCTestManifestDenyRefuses(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	n := countEgress(t)
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	writeManifest(t, cfgDir, "DENY bank/*\n")
	if err := ms.set("bank", "root", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "bank", "root", ItemLabels{Type: "api-key", Provider: "openrouter"})

	resp, code := ipcDispatch("test", `{"service":"bank","account":"root"}`, nil)
	if code != 1 || resp.Code != "manifest_denied" {
		t.Fatalf("DENY item must refuse manifest_denied: code=%d resp=%+v", code, resp)
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("denied test egressed %d times", atomic.LoadInt64(n))
	}
}

// KTD4: global mode lock refuses test on every path, including the
// otherwise-ungated IPC channel — egress must not bypass agent lock.
func TestIPCTestAgentModeLockRefuses(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	n := countEgress(t)
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	writeAgentPolicy(t, cfgDir, "lock", false)
	if err := ms.set("gh", "a", "ghp_x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})

	resp, code := ipcDispatch("test", `{"service":"gh","account":"a"}`, nil)
	if code != 1 || resp.Code != "agent_locked" {
		t.Fatalf("mode lock must refuse agent_locked: code=%d resp=%+v", code, resp)
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("locked test egressed %d times", atomic.LoadInt64(n))
	}
}

// An unreadable agent policy must fail closed — the IPC gate cannot prove
// mode isn't lock, matching the MCP agent_policy_read behavior.
func TestIPCTestPolicyReadFailsClosed(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	n := countEgress(t)
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	omDir := filepath.Join(cfgDir, "omaseal")
	if err := os.MkdirAll(omDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(omDir, "agent.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ms.set("gh", "a", "ghp_x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})

	resp, code := ipcDispatch("test", `{"service":"gh","account":"a"}`, nil)
	if code != 1 || resp.Code != "agent_policy_read" {
		t.Fatalf("unreadable policy must fail closed: code=%d resp=%+v", code, resp)
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("policy-read failure egressed %d times", atomic.LoadInt64(n))
	}
}

// Agent-side deletes must drop the labels/tests sidecars the same way
// `omaseal rm` does — otherwise tombstones reattach to a reused name.
func TestIPCDelClearsItemMeta(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	srv, _, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})
	if _, err := TestSecret("svc", "acct", "cli"); err != nil {
		t.Fatal(err)
	}

	resp, code := ipcDispatch("del", `{"service":"svc","account":"acct"}`, nil)
	if code != 0 {
		t.Fatalf("del: code=%d resp=%+v", code, resp)
	}
	if LabelFor("svc", "acct") != nil || TestResultFor("svc", "acct") != nil {
		t.Fatal("ipc del left labels/tests tombstones")
	}
}

func TestMCPDeleteClearsItemMeta(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	writeAgentPolicy(t, cfgDir, "open", false)
	srv, _, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})
	if _, err := TestSecret("svc", "acct", "cli"); err != nil {
		t.Fatal(err)
	}

	isErr, _ := mcpIsError(t, mcpCall("omaseal_delete", map[string]any{"service": "svc", "account": "acct"}))
	if isErr {
		t.Fatal("omaseal_delete failed")
	}
	if LabelFor("svc", "acct") != nil || TestResultFor("svc", "acct") != nil {
		t.Fatal("omaseal_delete left labels/tests tombstones")
	}
}

// KTD4 waiver: an unlisted item falls back to ASK, but a single test
// proceeds — the store lock already gates the key read.
func TestIPCTestFallbackAskProceeds(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	writeManifest(t, cfgDir, "DENY bank/*\n")
	srv, hits, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("api", "key", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "api", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})

	resp, code := ipcDispatch("test", `{"service":"api","account":"key"}`, nil)
	if code != 0 || resp.Verdict != "valid" {
		t.Fatalf("ASK-fallback test should proceed: code=%d resp=%+v", code, resp)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("egress hits=%d", atomic.LoadInt64(hits))
	}
}

// A provider body that echoes the Authorization header must never reach the
// IPC response — verdict fields carry reason enums, not provider text.
func TestIPCTestProviderBodyNeverLeaks(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	const key = "sk-or-v1-reflected"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fmt.Fprintf(w, `{"error":"upstream failed for %s"}`, r.Header.Get("Authorization"))
	}))
	t.Cleanup(srv.Close)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", key); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	resp, code := ipcDispatch("test", `{"service":"svc","account":"acct"}`, nil)
	if code != 0 || resp.Verdict != "could_not_test" {
		t.Fatalf("code=%d resp=%+v", code, resp)
	}
	b, _ := json.Marshal(resp)
	if strings.Contains(string(b), "reflected") {
		t.Fatalf("provider body echo leaked into ipc response: %s", b)
	}
}

func TestReadSecretFromDeadline(t *testing.T) {
	// The piped-secret read carries a deadline — a reader that never produces
	// data must fail, not hang.
	done := make(chan struct{})
	var s string
	var err error
	go func() {
		defer close(done)
		s, err = readSecretFrom(slowReader{}, 50*time.Millisecond)
	}()
	select {
	case <-done:
		if err == nil || s != "" {
			t.Fatalf("deadline read should error empty, got %q err=%v", s, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("readSecretFrom ignored its deadline")
	}
}

func TestReadSecretFromTrimsNewline(t *testing.T) {
	s, err := readSecretFrom(strings.NewReader("sekrit\n"), time.Second)
	if err != nil || s != "sekrit" {
		t.Fatalf("got %q err=%v", s, err)
	}
}

type slowReader struct{}

func (slowReader) Read([]byte) (int, error) {
	time.Sleep(time.Hour)
	return 0, nil
}

// The DENY recheck runs per item inside runTestBatch, not just at
// enumeration: a candidate list snapshotted before a DENY was added must
// not egress on the now-denied item. The denied row is skipped silently —
// the sweep reports only what it tested.
func TestRunTestBatchRechecksManifestDeny(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	stubSidecars(t)
	writeManifest(t, cfgDir, "DENY bank/*\n")
	n := countEgress(t)
	srv, _, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	// countEgress wraps the client but the counting transport isn't the
	// server's — hit the counter only for denials via a second server.
	if err := ms.set("bank", "root", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	if err := ms.set("api", "key", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "bank", "root", ItemLabels{Type: "api-key", Provider: "openrouter"})
	labelItem(t, "api", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})

	cands := []Item{
		{Service: "bank", Account: "root", Type: "api-key", Provider: "openrouter"},
		{Service: "api", Account: "key", Type: "api-key", Provider: "openrouter"},
	}
	var interrupted atomic.Bool
	var seen []string
	err := runTestBatch(cands, "test", &interrupted, func(it Item, r TestResult) {
		seen = append(seen, it.Service+"/"+it.Account)
	})
	if err != nil {
		t.Fatalf("runTestBatch: %v", err)
	}
	if len(seen) != 1 || seen[0] != "api/key" {
		t.Fatalf("denied candidate produced a result: %v", seen)
	}
	if !interrupted.Load() {
		t.Fatal("mid-run DENY did not mark the sweep interrupted")
	}
	if atomic.LoadInt64(n) != 1 {
		t.Fatalf("expected exactly 1 egress (allowed item only), got %d", atomic.LoadInt64(n))
	}
	if r := TestResultFor("bank", "root"); r != nil {
		t.Fatalf("denied item persisted a verdict: %+v", r)
	}
}

// IPC list keeps DENY rows — names are trusted-channel metadata — but must
// strip last_test_* for denied items, matching what `ipc test` refuses to
// compute and `omaseal_list` withholds. A persisted verdict would leak
// existence/validity past the DENY gate.
func TestIPCListSuppressesDenyVerdicts(t *testing.T) {
	mockKeyring(t)
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	stubSidecars(t)
	// ALLOW keeps api/key out of the KTD4b ASK-suppression path so its
	// verdict survives list enrichment without an agent session.
	writeManifest(t, cfgDir, "DENY bank/*\nALLOW api/*\n")
	if err := saveTestResult("bank", "root", TestResult{
		Verdict:  verdictValid,
		Provider: "openrouter",
		TestedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveTestResult("api", "key", TestResult{
		Verdict:  verdictValid,
		Provider: "openrouter",
		TestedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	old := currentStore
	currentStore = &cliFakeStore{list: []Item{
		{Service: "bank", Account: "root"},
		{Service: "api", Account: "key"},
	}}
	t.Cleanup(func() { currentStore = old })

	resp, code := ipcDispatch("list", `{}`, nil)
	if code != 0 || len(resp.Items) != 2 {
		t.Fatalf("list: code=%d items=%v", code, resp.Items)
	}
	var bank, api *Item
	for i := range resp.Items {
		if resp.Items[i].Service == "bank" {
			bank = &resp.Items[i]
		} else {
			api = &resp.Items[i]
		}
	}
	if bank == nil || api == nil {
		t.Fatalf("rows missing: %v", resp.Items)
	}
	if bank.LastTestVerdict != "" || bank.LastTestAt != nil || bank.LastTestProvider != "" {
		t.Fatalf("DENY item leaked verdict fields: %+v", bank)
	}
	if api.LastTestVerdict != verdictValid || api.LastTestAt == nil {
		t.Fatalf("allowed item lost its verdict: %+v", api)
	}
}
