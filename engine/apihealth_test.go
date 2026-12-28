package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func feedStdin(t *testing.T, input string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(input); err != nil {
		t.Fatal(err)
	}
	w.Close()
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = old })
}

func mcpContentTexts(t *testing.T, resp *mcpResponse) []string {
	t.Helper()
	var content []map[string]any
	switch r := resp.Result.(type) {
	case mcpToolCallResponse:
		content = r.Content
	case map[string]any:
		raw, _ := r["content"].([]map[string]any)
		content = raw
	default:
		t.Fatalf("unexpected MCP result type %T", resp.Result)
	}
	out := make([]string, 0, len(content))
	for _, c := range content {
		s, _ := c["text"].(string)
		out = append(out, s)
	}
	return out
}

// --- expiry model ---------------------------------------------------------

func TestValidationExpiryRules(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	later := now.Add(2 * time.Hour)
	past := now.Add(-time.Minute)
	explicit := now.Add(48 * time.Hour)

	cases := []struct {
		name string
		r    TestResult
		want *time.Time
	}{
		{"valid default 7d", TestResult{Verdict: verdictValid, TestedAt: now}, ptrTime(now.Add(apiKeyValidationTTL))},
		{"valid capped by key expiry", TestResult{Verdict: verdictValid, TestedAt: now, KeyExpiry: &later}, &later},
		{"valid longer key expiry does not extend", TestResult{Verdict: verdictValid, TestedAt: now, KeyExpiry: ptrTime(now.Add(30 * 24 * time.Hour))}, ptrTime(now.Add(apiKeyValidationTTL))},
		{"valid past key expiry", TestResult{Verdict: verdictValid, TestedAt: now, KeyExpiry: &past}, &past},
		{"could_not_test default freshness", TestResult{Verdict: verdictCouldNotTest, TestedAt: now}, ptrTime(now.Add(testFreshnessTTL))},
		{"could_not_test retry hint longer", TestResult{Verdict: verdictCouldNotTest, TestedAt: now, RetryAfterMS: (10 * time.Minute).Milliseconds()}, ptrTime(now.Add(10 * time.Minute))},
		{"could_not_test short retry hint floors at freshness", TestResult{Verdict: verdictCouldNotTest, TestedAt: now, RetryAfterMS: 1000}, ptrTime(now.Add(testFreshnessTTL))},
		{"invalid never expires", TestResult{Verdict: verdictInvalid, TestedAt: now}, nil},
		{"explicit expires_at wins", TestResult{Verdict: verdictValid, TestedAt: now, ExpiresAt: &explicit}, &explicit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := validationExpiresAt(tc.r)
			if tc.want == nil {
				if got != nil {
					t.Fatalf("validationExpiresAt = %v, want nil", got)
				}
				return
			}
			if got == nil || !got.Equal(*tc.want) {
				t.Fatalf("validationExpiresAt = %v, want %v", got, *tc.want)
			}
		})
	}

	valid := TestResult{Verdict: verdictValid, TestedAt: now}
	if valid.isStaleAt(now.Add(apiKeyValidationTTL - time.Second)) {
		t.Fatal("valid verdict stale before expiry")
	}
	if !valid.isStaleAt(now.Add(apiKeyValidationTTL)) {
		t.Fatal("valid verdict not stale at expiry")
	}
	if !valid.isStaleAt(now.Add(apiKeyValidationTTL + time.Second)) {
		t.Fatal("valid verdict not stale after expiry")
	}
	if (TestResult{Verdict: verdictInvalid, TestedAt: now}).isStaleAt(now.Add(365 * 24 * time.Hour)) {
		t.Fatal("invalid verdict must never become stale")
	}
	if !(TestResult{Verdict: verdictCouldNotTest, TestedAt: now}).isStaleAt(now.Add(testFreshnessTTL)) {
		t.Fatal("could_not_test verdict not stale at freshness expiry")
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestTestResultDue(t *testing.T) {
	now := time.Now().UTC()
	fresh := TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now}
	stale := TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now.Add(-8 * 24 * time.Hour)}
	invalid := TestResult{Verdict: verdictInvalid, Provider: "openrouter", TestedAt: now.Add(-8 * 24 * time.Hour)}
	cases := []struct {
		name     string
		r        *TestResult
		provider string
		want     bool
	}{
		{"nil verdict", nil, "openrouter", true},
		{"empty verdict", &TestResult{Provider: "openrouter"}, "openrouter", true},
		{"provider mismatch", &fresh, "groq", true},
		{"fresh valid", &fresh, "openrouter", false},
		{"expired valid", &stale, "openrouter", true},
		{"invalid skipped", &invalid, "openrouter", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := testResultDue(tc.r, tc.provider, now); got != tc.want {
				t.Fatalf("testResultDue = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTestSecretStampsExpiryAndJSON(t *testing.T) {
	ms := mockKeyring(t)
	tempXDG(t)
	resetLogForTest(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusOK, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-live"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	before := time.Now().UTC()
	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdictValid || res.Stale {
		t.Fatalf("fresh result = %+v", res)
	}
	if res.ExpiresAt == nil {
		t.Fatal("fresh result missing expires_at")
	}
	wantExp := res.TestedAt.Add(apiKeyValidationTTL)
	if !res.ExpiresAt.Equal(wantExp) || res.ExpiresAt.Before(before.Add(apiKeyValidationTTL-time.Minute)) {
		t.Fatalf("expires_at = %v, want ~%v", res.ExpiresAt, wantExp)
	}

	persisted := TestResultFor("svc", "acct")
	if persisted == nil || persisted.ExpiresAt == nil || !persisted.ExpiresAt.Equal(*res.ExpiresAt) {
		t.Fatalf("persisted result = %+v", persisted)
	}
	if persisted.Stale {
		t.Fatal("runtime Stale marker was persisted")
	}
	b, err := json.Marshal(persisted)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"expires_at"`) || strings.Contains(string(b), `"stale"`) {
		t.Fatalf("persisted JSON = %s", b)
	}

	// Cached results still carry the expiry and are not stale inside it.
	cached, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if !cached.Cached || cached.ExpiresAt == nil || cached.Stale {
		t.Fatalf("cached result = %+v", cached)
	}
	if *hits != 1 {
		t.Fatalf("hits = %d, want 1", *hits)
	}

	// A fresh key revalidation replaces the expired deadline and clears staleness.
	old := TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: time.Now().UTC().Add(-8 * 24 * time.Hour)}
	if err := saveTestResult("svc", "acct", old); err != nil {
		t.Fatal(err)
	}
	res, err = TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if res.Stale || res.ExpiresAt == nil || !res.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("revalidated result = %+v", res)
	}
	if *hits != 2 {
		t.Fatalf("hits after revalidation = %d, want 2", *hits)
	}
}

func TestEnrichStaleVerdictAndBadge(t *testing.T) {
	tempXDG(t)
	resetLogForTest(t)
	now := time.Now().UTC()
	if err := saveTestResult("svc", "old", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now.Add(-8 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := saveTestResult("svc", "bad", TestResult{Verdict: verdictInvalid, Provider: "openrouter", TestedAt: now.Add(-8 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	items := EnrichItemsWithTestResults([]Item{
		{Service: "svc", Account: "old"},
		{Service: "svc", Account: "bad"},
	})
	if items[0].LastTestExpiresAt == nil || !items[0].LastTestStale {
		t.Fatalf("old valid item = %+v", items[0])
	}
	if items[1].LastTestStale {
		t.Fatalf("invalid item must not be stale: %+v", items[1])
	}
	// Fresh valid item has an expiry and no stale marker.
	if err := saveTestResult("svc", "new", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now}); err != nil {
		t.Fatal(err)
	}
	fresh := EnrichItemsWithTestResults([]Item{{Service: "svc", Account: "new"}})[0]
	if fresh.LastTestExpiresAt == nil || fresh.LastTestStale {
		t.Fatalf("fresh item = %+v", fresh)
	}

	at := now
	got := itemLabelText(Item{Type: "api-key", Provider: "openrouter", LastTestVerdict: verdictValid, LastTestAt: &at, LastTestStale: true})
	if !strings.Contains(got, "[STALE]") {
		t.Fatalf("itemLabelText = %q, want [STALE]", got)
	}
	got = itemLabelText(Item{Type: "api-key", Provider: "openrouter", LastTestVerdict: verdictValid, LastTestAt: &at})
	if strings.Contains(got, "[STALE]") {
		t.Fatalf("fresh itemLabelText = %q", got)
	}
}

// --- save-time auto test --------------------------------------------------

func TestSetAutoTestsLabeledKey(t *testing.T) {
	fs := &cliFakeStore{items: map[string]string{}}
	swapTestStore(t, fs)
	tempXDG(t)
	resetLogForTest(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusOK, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	feedStdin(t, "sk-or-v1-saved\n")
	const key = "sk-or-v1-saved"

	var out string
	errOut := captureStderr(t, func() {
		out = runHandler(t, handleSet, "set", "svc", "acct", "--provider", "openrouter")
	})
	if !strings.Contains(out, "ok") {
		t.Fatalf("stdout = %q", out)
	}
	if !strings.Contains(errOut, "key test:") || !strings.Contains(errOut, "valid") {
		t.Fatalf("stderr missing key test notice: %q", errOut)
	}
	if strings.Contains(errOut, key) || strings.Contains(out, key) {
		t.Fatalf("secret leaked into output: stdout=%q stderr=%q", out, errOut)
	}
	if *hits != 1 {
		t.Fatalf("egress hits = %d, want 1", *hits)
	}
	if got := fs.items["svc/acct"]; got != key {
		t.Fatal("saved value mismatch")
	}
	res := TestResultFor("svc", "acct")
	if res == nil || res.Verdict != verdictValid || res.ExpiresAt == nil {
		t.Fatalf("persisted auto-test = %+v", res)
	}
}

func TestSetAutoTestInvalidNoticeStillSaves(t *testing.T) {
	fs := &cliFakeStore{items: map[string]string{}}
	swapTestStore(t, fs)
	tempXDG(t)
	resetLogForTest(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusUnauthorized, `{"error":"unauthorized"}`)
	pointProvider(t, "openrouter", srv.URL)
	feedStdin(t, "sk-or-v1-rejected\n")

	var out string
	errOut := captureStderr(t, func() {
		out = runHandler(t, handleSet, "set", "svc", "acct", "--provider", "openrouter")
	})
	if !strings.Contains(out, "ok") || !strings.Contains(errOut, "invalid") {
		t.Fatalf("stdout=%q stderr=%q", out, errOut)
	}
	if *hits != 1 {
		t.Fatalf("hits = %d, want 1", *hits)
	}
	if got := fs.items["svc/acct"]; got != "sk-or-v1-rejected" {
		t.Fatal("save did not persist rejected key")
	}
	res := TestResultFor("svc", "acct")
	if res == nil || res.Verdict != verdictInvalid || res.ExpiresAt != nil {
		t.Fatalf("persisted invalid result = %+v", res)
	}
}

func TestSetUnlabeledDoesNotAutoTest(t *testing.T) {
	fs := &cliFakeStore{items: map[string]string{}}
	swapTestStore(t, fs)
	tempXDG(t)
	resetLogForTest(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusOK, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	feedStdin(t, "plain-value\n")

	var out string
	errOut := captureStderr(t, func() {
		out = runHandler(t, handleSet, "set", "svc", "acct")
	})
	if !strings.Contains(out, "ok") || strings.Contains(errOut, "key test:") {
		t.Fatalf("stdout=%q stderr=%q", out, errOut)
	}
	if *hits != 0 {
		t.Fatalf("unlabeled save egressed %d times", *hits)
	}
	if LabelFor("svc", "acct") != nil || TestResultFor("svc", "acct") != nil {
		t.Fatal("unlabeled save created label or test metadata")
	}
	if got := fs.items["svc/acct"]; got != "plain-value" {
		t.Fatal("plain value not saved")
	}
}

func TestSetLabelRefusalSkipsAutoTest(t *testing.T) {
	fs := &cliFakeStore{items: map[string]string{}}
	swapTestStore(t, fs)
	tempXDG(t)
	resetLogForTest(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusOK, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	// A stale pre-existing label must not be tested after the requested label
	// write is refused: the new value may belong to a different provider.
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})
	t.Setenv("OMASEAL_REPLICA", "1")
	feedStdin(t, "sk-or-v1-new\n")

	var out string
	errOut := captureStderr(t, func() {
		out = runHandler(t, handleSet, "set", "svc", "acct", "--provider", "openrouter")
	})
	if !strings.Contains(out, "ok") || !strings.Contains(errOut, "label not written") {
		t.Fatalf("stdout=%q stderr=%q", out, errOut)
	}
	if strings.Contains(errOut, "key test:") {
		t.Fatalf("refused label still auto-tested: %q", errOut)
	}
	if *hits != 0 {
		t.Fatalf("label refusal egressed %d times", *hits)
	}
	if got := fs.items["svc/acct"]; got != "sk-or-v1-new" {
		t.Fatal("save did not persist despite label refusal")
	}
}

func TestSetAutoTestFailureIsBestEffort(t *testing.T) {
	fs := &cliFakeStore{items: map[string]string{}}
	swapTestStore(t, fs)
	tempXDG(t)
	resetLogForTest(t)
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})
	disableAutoTest(t)
	feedStdin(t, "sk-or-v1-value\n")

	var out string
	errOut := captureStderr(t, func() {
		out = runHandler(t, handleSet, "set", "svc", "acct")
	})
	if !strings.Contains(out, "ok") || strings.Contains(errOut, "key test:") {
		t.Fatalf("stdout=%q stderr=%q", out, errOut)
	}
	if got := fs.items["svc/acct"]; got != "sk-or-v1-value" {
		t.Fatal("value not saved when auto-test failed")
	}
}

func TestSetAutoTestSkipsUnreadableManifest(t *testing.T) {
	fs := &cliFakeStore{items: map[string]string{}}
	swapTestStore(t, fs)
	_, cfg := tempXDG(t)
	resetLogForTest(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusOK, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	// A directory where the manifest file belongs makes LoadManifest return an
	// error. Auto-test must fail closed without touching the store or network.
	if err := os.MkdirAll(filepath.Join(cfg, "omaseal", "ai-manifest.txt"), 0o700); err != nil {
		t.Fatal(err)
	}
	feedStdin(t, "sk-or-v1-value\n")

	var out string
	errOut := captureStderr(t, func() {
		out = runHandler(t, handleSet, "set", "svc", "acct", "--provider", "openrouter")
	})
	if !strings.Contains(out, "ok") || strings.Contains(errOut, "key test:") {
		t.Fatalf("stdout=%q stderr=%q", out, errOut)
	}
	if *hits != 0 {
		t.Fatalf("unreadable manifest egressed %d times", *hits)
	}
	if got := fs.items["svc/acct"]; got != "sk-or-v1-value" {
		t.Fatal("save did not persist when auto-test was skipped")
	}
	if LabelFor("svc", "acct") == nil {
		t.Fatal("label missing after best-effort auto-test skip")
	}
	if TestResultFor("svc", "acct") != nil {
		t.Fatal("skipped auto-test wrote a result")
	}
}

func TestIPCAutoTestStoresResult(t *testing.T) {
	mcpFixture(t)
	writeAgentPolicy(t, os.Getenv("XDG_CONFIG_HOME"), "open", false)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusOK, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	resp, code := ipcDispatch("set", `{"service":"svc","account":"acct"}`, strings.NewReader("sk-or-v1-ipc\n"))
	if code != 0 || resp.OK != "ok" {
		t.Fatalf("ipc set: code=%d resp=%+v", code, resp)
	}
	if resp.TestResult == nil || resp.TestResult.Verdict != verdictValid || resp.TestResult.ExpiresAt == nil {
		t.Fatalf("ipc response auto-test = %+v", resp.TestResult)
	}
	if got := TestResultFor("svc", "acct"); got == nil || got.Verdict != verdictValid {
		t.Fatalf("ipc persisted result = %+v", got)
	}
	if *hits != 1 {
		t.Fatalf("hits = %d, want 1", *hits)
	}
	if strings.Contains(jsonString(t, resp), "sk-or-v1-ipc") {
		t.Fatal("secret leaked in IPC response")
	}
}

func TestIPCAutoTestSkipsLockedOrUnreadablePolicy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		write func(t *testing.T, cfg string)
	}{
		{"lock mode", func(t *testing.T, cfg string) { writeAgentPolicy(t, cfg, "lock", false) }},
		{"unreadable policy", func(t *testing.T, cfg string) {
			dir := filepath.Join(cfg, "omaseal")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte("{bad"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mcpFixture(t)
			cfg := os.Getenv("XDG_CONFIG_HOME")
			tc.write(t, cfg)
			resetTestPace(t)
			hits := countEgress(t)
			labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

			resp, code := ipcDispatch("set", `{"service":"svc","account":"acct"}`, strings.NewReader("sk-or-v1-ipc\n"))
			if code != 0 || resp.OK != "ok" {
				t.Fatalf("ipc set should still save: code=%d resp=%+v", code, resp)
			}
			if resp.TestResult != nil {
				t.Fatalf("locked/unreadable policy returned test result: %+v", resp.TestResult)
			}
			if TestResultFor("svc", "acct") != nil {
				t.Fatal("locked/unreadable policy persisted a test result")
			}
			if *hits != 0 {
				t.Fatalf("egress hits = %d, want 0", *hits)
			}
		})
	}
}

func jsonString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMCPSetAutoTestsLabeledKey(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusOK, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})
	const key = "sk-or-v1-mcp-save"

	resp := mcpCall("omaseal_set", map[string]any{"service": "svc", "account": "acct", "secret": key})
	texts := mcpContentTexts(t, resp)
	if len(texts) != 2 || texts[0] != "ok" || !strings.Contains(texts[1], "key test:") || !strings.Contains(texts[1], "valid") {
		t.Fatalf("mcp set texts = %q", texts)
	}
	if strings.Contains(strings.Join(texts, " "), key) {
		t.Fatalf("secret leaked into MCP response: %q", texts)
	}
	if *hits != 1 {
		t.Fatalf("hits = %d, want 1", *hits)
	}
	if got, _ := ms.get("svc", "acct"); got != key {
		t.Fatal("mcp save value mismatch")
	}
	if got := TestResultFor("svc", "acct"); got == nil || got.Verdict != verdictValid || got.ExpiresAt == nil {
		t.Fatalf("mcp persisted result = %+v", got)
	}
}

func TestMCPSetUnlabeledStaysPlainOk(t *testing.T) {
	cfg, _ := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	resetTestPace(t)
	hits := countEgress(t)

	resp := mcpCall("omaseal_set", map[string]any{"service": "svc", "account": "acct", "secret": "plain"})
	texts := mcpContentTexts(t, resp)
	if len(texts) != 1 || texts[0] != "ok" {
		t.Fatalf("unlabeled MCP set texts = %q, want [ok]", texts)
	}
	if *hits != 0 || TestResultFor("svc", "acct") != nil {
		t.Fatal("unlabeled MCP set tested or egressed")
	}
}

// --- stale-only sweep -----------------------------------------------------

func TestFilterStaleTestable(t *testing.T) {
	tempXDG(t)
	resetLogForTest(t)
	now := time.Now().UTC()
	future := now.Add(24 * time.Hour)
	past := now.Add(-time.Minute)
	save := func(service, account string, r TestResult) {
		t.Helper()
		if err := saveTestResult(service, account, r); err != nil {
			t.Fatal(err)
		}
	}
	save("fresh", "valid", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now})
	save("old", "valid", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now.Add(-8 * 24 * time.Hour)})
	save("invalid", "key", TestResult{Verdict: verdictInvalid, Provider: "openrouter", TestedAt: now.Add(-8 * 24 * time.Hour)})
	save("fresh", "couldnot", TestResult{Verdict: verdictCouldNotTest, Provider: "openrouter", TestedAt: now})
	save("old", "couldnot", TestResult{Verdict: verdictCouldNotTest, Provider: "openrouter", TestedAt: now.Add(-time.Hour)})
	save("mismatch", "key", TestResult{Verdict: verdictValid, Provider: "github", TestedAt: now})
	save("expiring", "soon", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now.Add(-time.Hour), KeyExpiry: &past})
	save("explicit", "past", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now, ExpiresAt: &past})
	save("explicit", "future", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now.Add(-10 * 24 * time.Hour), ExpiresAt: &future})

	all := []Item{
		{Service: "fresh", Account: "valid", Provider: "openrouter"},
		{Service: "old", Account: "valid", Provider: "openrouter"},
		{Service: "invalid", Account: "key", Provider: "openrouter"},
		{Service: "fresh", Account: "couldnot", Provider: "openrouter"},
		{Service: "old", Account: "couldnot", Provider: "openrouter"},
		{Service: "mismatch", Account: "key", Provider: "openrouter"},
		{Service: "expiring", Account: "soon", Provider: "openrouter"},
		{Service: "explicit", Account: "past", Provider: "openrouter"},
		{Service: "explicit", Account: "future", Provider: "openrouter"},
		{Service: "never", Account: "tested", Provider: "openrouter"},
	}
	got := filterStaleTestable(all)
	var keys []string
	for _, it := range got {
		keys = append(keys, statKey(it.Service, it.Account))
	}
	sort.Strings(keys)
	want := []string{
		"expiring/soon",
		"explicit/past",
		"mismatch/key",
		"never/tested",
		"old/couldnot",
		"old/valid",
	}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("filterStaleTestable = %v, want %v", keys, want)
	}
}

func TestRunTestAllStaleAppliesLimitAfterFilter(t *testing.T) {
	fs := bulkFixture(t, map[string]string{
		"old/one":    "sk-or-v1-one",
		"never/two":  "sk-or-v1-two",
		"mismatch/3": "sk-or-v1-three",
		"fresh/four": "sk-or-v1-four",
		"invalid/5":  "sk-or-v1-five",
		"other/key":  "not-an-openrouter-key",
	})
	resetLogForTest(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusOK, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	now := time.Now().UTC()
	for _, k := range []string{"old/one", "never/two", "mismatch/3", "fresh/four", "invalid/5"} {
		svc, acct, _ := strings.Cut(k, "/")
		labelItem(t, svc, acct, ItemLabels{Type: "api-key", Provider: "openrouter"})
	}
	labelItem(t, "other", "key", ItemLabels{Type: "api-key", Provider: "github"})
	if err := saveTestResult("old", "one", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now.Add(-8 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := saveTestResult("fresh", "four", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := saveTestResult("invalid", "5", TestResult{Verdict: verdictInvalid, Provider: "openrouter", TestedAt: now.Add(-8 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := saveTestResult("mismatch", "3", TestResult{Verdict: verdictValid, Provider: "github", TestedAt: now}); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	code := runTestAllFiltered(&buf, "openrouter", 2, true, true)
	if code != 0 {
		t.Fatalf("code=%d output:\n%s", code, buf.String())
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 2 progress + summary, got %d:\n%s", len(lines), buf.String())
	}
	var sum testAllSummary
	if err := json.Unmarshal([]byte(lines[2]), &sum); err != nil {
		t.Fatalf("summary JSON: %v (%q)", err, lines[2])
	}
	if !sum.Stale || sum.Total != 2 || sum.Completed != 2 || sum.CountsByVerdict[verdictValid] != 2 {
		t.Fatalf("summary = %+v", sum)
	}
	if *hits != 2 {
		t.Fatalf("egress hits = %d, want 2 (limit after filter)", *hits)
	}
	if strings.Contains(buf.String(), "fresh/four") || strings.Contains(buf.String(), "invalid/5") || strings.Contains(buf.String(), "other/key") {
		t.Fatalf("excluded items appeared in sweep:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), `"stale":true`) {
		t.Fatalf("progress/summary omitted stale marker:\n%s", buf.String())
	}
	_ = fs
}

func TestRunTestAllStaleNoDueKeys(t *testing.T) {
	bulkFixture(t, map[string]string{"fresh/key": "sk-or-v1-fresh"})
	resetLogForTest(t)
	resetTestPace(t)
	hits := countEgress(t)
	labelItem(t, "fresh", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	if err := saveTestResult("fresh", "key", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	code := runTestAllFiltered(&buf, "", 0, false, true)
	if code != 0 {
		t.Fatalf("code=%d", code)
	}
	if strings.TrimSpace(buf.String()) != "no stale or untested keys" {
		t.Fatalf("plain output = %q", buf.String())
	}
	buf.Reset()
	code = runTestAllFiltered(&buf, "", 0, true, true)
	if code != 0 {
		t.Fatalf("json code=%d", code)
	}
	var sum testAllSummary
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &sum); err != nil {
		t.Fatalf("summary JSON: %v (%q)", err, buf.String())
	}
	if !sum.Stale || sum.Total != 0 || sum.Completed != 0 {
		t.Fatalf("summary = %+v", sum)
	}
	if *hits != 0 {
		t.Fatalf("no-due sweep egressed %d times", *hits)
	}
}

func TestMCPTestAllStaleFilter(t *testing.T) {
	_, cfg := mcpTestAllFixture(t, map[string]string{
		"fresh/key": "sk-or-v1-fresh",
		"old/key":   "not-an-openrouter-key", // format_mismatch live, no egress
		"bad/key":   "sk-or-v1-bad",
	})
	writeAgentPolicy(t, cfg, "open", false)
	resetTestPace(t)
	labelItem(t, "fresh", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	labelItem(t, "old", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	labelItem(t, "bad", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	now := time.Now().UTC()
	if err := saveTestResult("fresh", "key", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := saveTestResult("old", "key", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: now.Add(-8 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := saveTestResult("bad", "key", TestResult{Verdict: verdictInvalid, Provider: "openrouter", TestedAt: now.Add(-8 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}

	isErr, txt := mcpIsError(t, mcpCall("omaseal_test_all", map[string]any{"stale": true}))
	if isErr {
		t.Fatalf("stale test_all failed: %q", txt)
	}
	var sum testAllSummary
	if err := json.Unmarshal([]byte(txt), &sum); err != nil {
		t.Fatalf("summary not JSON: %v (%q)", err, txt)
	}
	if !sum.Stale || sum.Total != 1 || sum.Completed != 1 || sum.CountsByVerdict[verdictCouldNotTest] != 1 {
		t.Fatalf("summary = %+v (raw %q)", sum, txt)
	}
}

// --- doctor ---------------------------------------------------------------

func TestCheckAPIKeyHealth(t *testing.T) {
	_, cfg := tempXDG(t)
	resetLogForTest(t)
	if r := checkAPIKeyHealth(); !r.ok || !strings.Contains(r.message, "no labeled API keys") {
		t.Fatalf("no labels check = %+v", r)
	}
	labelItem(t, "fresh", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	if err := saveTestResult("fresh", "key", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if r := checkAPIKeyHealth(); !r.ok || !strings.Contains(r.message, "all current") || !strings.Contains(r.message, "1 valid") {
		t.Fatalf("fresh check = %+v", r)
	}

	labelItem(t, "bad", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	if err := saveTestResult("bad", "key", TestResult{Verdict: verdictInvalid, Provider: "openrouter", TestedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "old", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	if err := saveTestResult("old", "key", TestResult{Verdict: verdictValid, Provider: "openrouter", TestedAt: time.Now().UTC().Add(-8 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "never", "key", ItemLabels{Type: "api-key", Provider: "groq"})
	// Denied labels and non-provider labels do not count.
	labelItem(t, "denied", "key", ItemLabels{Type: "api-key", Provider: "openrouter"})
	labelItem(t, "note", "key", ItemLabels{Type: "text"})
	if err := os.MkdirAll(filepath.Join(cfg, "omaseal"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg, "omaseal", "ai-manifest.txt"), []byte("DENY denied/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r := checkAPIKeyHealth()
	if r.ok || !r.optional {
		t.Fatalf("overdue check = %+v, want optional warn", r)
	}
	for _, want := range []string{"4 labeled API key(s)", "2 valid", "1 invalid", "1 untested", "1 stale", "omaseal test --all --stale"} {
		if !strings.Contains(r.message, want) {
			t.Errorf("message %q missing %q", r.message, want)
		}
	}
}

func TestCLIAskSaveAutoTestsLabeledKey(t *testing.T) {
	ms := mockKeyring(t)
	tempXDG(t)
	graphical(t)
	forceZenity(t, `printf 'sk-or-v1-asked\n'`)
	resetLogForTest(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusOK, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	var out string
	errOut := captureStderr(t, func() {
		out = runHandler(t, handleAskSave, "ask-save", "svc", "acct")
	})
	if !strings.Contains(out, "ok") || !strings.Contains(errOut, "key test:") || !strings.Contains(errOut, "valid") {
		t.Fatalf("stdout=%q stderr=%q", out, errOut)
	}
	if *hits != 1 {
		t.Fatalf("hits = %d, want 1", *hits)
	}
	if got, _ := ms.get("svc", "acct"); got != "sk-or-v1-asked" {
		t.Fatal("dialog value was not stored")
	}
	if got := TestResultFor("svc", "acct"); got == nil || got.Verdict != verdictValid || got.ExpiresAt == nil {
		t.Fatalf("ask-save persisted result = %+v", got)
	}
}

func TestMCPAskSaveAutoTestsAlreadyLabeledKey(t *testing.T) {
	cfg, ms := mcpFixture(t)
	writeAgentPolicy(t, cfg, "open", false)
	graphical(t)
	forceZenity(t, `printf 'sk-or-v1-asked\n'`)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, http.StatusOK, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	resp := mcpCall("omaseal_ask_save", map[string]any{"service": "svc", "account": "acct"})
	texts := mcpContentTexts(t, resp)
	if len(texts) != 2 || texts[0] != "ok" || !strings.Contains(texts[1], "key test:") || !strings.Contains(texts[1], "valid") {
		t.Fatalf("mcp ask-save texts = %q", texts)
	}
	if strings.Contains(strings.Join(texts, " "), "sk-or-v1-asked") {
		t.Fatal("secret leaked into MCP response")
	}
	if *hits != 1 {
		t.Fatalf("hits = %d, want 1", *hits)
	}
	if got, _ := ms.get("svc", "acct"); got != "sk-or-v1-asked" {
		t.Fatal("dialog value was not stored")
	}
	if got := TestResultFor("svc", "acct"); got == nil || got.Verdict != verdictValid || got.ExpiresAt == nil {
		t.Fatalf("mcp ask-save persisted result = %+v", got)
	}
}

func TestBinaryStaleSweepAndListMeta(t *testing.T) {
	home := t.TempDir()
	seedNativeStoreHome(t, home, map[string]string{
		"cf/old":   "not-a-cf-prefix", // format_mismatch live, no egress
		"or/fresh": "sk-or-v1-fresh",
	})
	now := time.Now().UTC()
	oldAt := now.Add(-8 * 24 * time.Hour)
	writeSidecarFile(t, home, "labels.json", `{
		"cf/old": {"type": "api-key", "provider": "cloudflare"},
		"or/fresh": {"type": "api-key", "provider": "openrouter"}
	}`)
	writeSidecarFile(t, home, "tests.json", fmt.Sprintf(`{
		"cf/old": {"verdict": "valid", "provider": "cloudflare", "tested_at": %q},
		"or/fresh": {"verdict": "valid", "provider": "openrouter", "tested_at": %q}
	}`, oldAt.Format(time.RFC3339), now.Format(time.RFC3339)))

	r := runBinaryHome(t, home, "", nil, "ls", "--json")
	if r.code != 0 {
		t.Fatalf("ls --json: code=%d stderr=%q", r.code, r.stderr)
	}
	var items []Item
	if err := json.Unmarshal([]byte(r.stdout), &items); err != nil {
		t.Fatalf("ls --json parse: %v (%q)", err, r.stdout)
	}
	byKey := map[string]Item{}
	for _, it := range items {
		byKey[it.Service+"/"+it.Account] = it
	}
	old := byKey["cf/old"]
	if !old.LastTestStale || old.LastTestExpiresAt == nil {
		t.Fatalf("old list metadata = %+v", old)
	}
	fresh := byKey["or/fresh"]
	if fresh.LastTestStale || fresh.LastTestExpiresAt == nil {
		t.Fatalf("fresh list metadata = %+v", fresh)
	}

	r = runBinaryHome(t, home, "", nil, "test", "--all", "--stale", "--json")
	if r.code != 2 {
		t.Fatalf("test --all --stale: code=%d\n%s%s", r.code, r.stdout, r.stderr)
	}
	lines := strings.Split(strings.TrimRight(r.stdout, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 1 progress + 1 summary, got %d:\n%s", len(lines), r.stdout)
	}
	var sum testAllSummary
	if err := json.Unmarshal([]byte(lines[1]), &sum); err != nil {
		t.Fatalf("summary JSON: %v (%q)", err, lines[1])
	}
	if !sum.Stale || sum.Total != 1 || sum.Completed != 1 || sum.CountsByVerdict[verdictCouldNotTest] != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	if strings.Contains(r.stdout, "or/fresh") {
		t.Fatalf("fresh key appeared in stale sweep:\n%s", r.stdout)
	}
}
