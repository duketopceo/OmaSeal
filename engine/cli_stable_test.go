package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

// These tests pin the output other programs depend on: the Quickshell panel
// (list --json, agent status --json, logs --json, get, set, del), MCP clients
// (the stdio server), plugins (ipc) and scripts. They run the real binary
// with piped stdio — exactly how those consumers call it.

var (
	binOnce sync.Once
	binDir  string
	binPath string
	binErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if binDir != "" {
		os.RemoveAll(binDir)
	}
	os.Exit(code)
}

func testBinary(t *testing.T) string {
	t.Helper()
	binOnce.Do(func() {
		binDir, binErr = os.MkdirTemp("", "omaseal-bin-")
		if binErr != nil {
			return
		}
		binPath = filepath.Join(binDir, "omaseal")
		out, err := exec.Command("go", "build", "-o", binPath, ".").CombinedOutput()
		if err != nil {
			binErr = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if binErr != nil {
		t.Fatalf("building the binary: %v", binErr)
	}
	return binPath
}

type result struct {
	stdout, stderr string
	code           int
}

// runBinary runs omaseal in a throwaway HOME with piped stdio and no display
// or session bus, so output depends only on the code under test.
func runBinary(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	return runBinaryHome(t, t.TempDir(), stdin, nil, args...)
}

// runBinaryHome is runBinary against a caller-owned HOME so state seeded
// earlier (sidecars, a real native store) persists across invocations.
func runBinaryHome(t *testing.T, home, stdin string, extraEnv []string, args ...string) result {
	t.Helper()
	rt := filepath.Join(home, "rt")
	if err := os.MkdirAll(rt, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(testBinary(t), args...)
	cmd.Dir = home
	cmd.Env = append([]string{
		"HOME=" + home, "XDG_CONFIG_HOME=" + home + "/c", "XDG_DATA_HOME=" + home + "/d",
		"XDG_STATE_HOME=" + home + "/s", "XDG_RUNTIME_DIR=" + rt,
		"PATH=" + os.Getenv("PATH"), "TERM=xterm-256color",
	}, extraEnv...)
	cmd.Stdin = strings.NewReader(stdin)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("omaseal %v timed out", args)
	}
	code := cmd.ProcessState.ExitCode()
	return result{so.String(), se.String(), code}
}

func TestVersionOutputsAreStable(t *testing.T) {
	want := fmt.Sprintf("omaseal dev (unknown) %s/%s\n", runtime.GOOS, runtime.GOARCH)
	for _, args := range [][]string{{"version"}, {"--version"}, {"-v"}} {
		r := runBinary(t, "", args...)
		if r.stdout != want || r.code != 0 {
			t.Errorf("omaseal %v: stdout=%q code=%d, want %q code 0", args, r.stdout, r.code, want)
		}
	}
}

func TestIPCPingIsByteStable(t *testing.T) {
	r := runBinary(t, "", "ipc", "ping", "{}")
	if r.stdout != "{\"ok\":\"pong\"}\n" || r.code != 0 {
		t.Fatalf("ipc ping: stdout=%q code=%d", r.stdout, r.code)
	}
}

func keysOf(m map[string]any) []string {
	k := make([]string, 0, len(m))
	for key := range m {
		k = append(k, key)
	}
	sort.Strings(k)
	return k
}

// The panel parses this JSON; its key set must not drift.
func TestAgentStatusJSONKeySetIsStable(t *testing.T) {
	r := runBinary(t, "", "agent", "status", "--json")
	var m map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &m); err != nil {
		t.Fatalf("agent status --json is not JSON: %v\n%q", err, r.stdout)
	}
	want := []string{"agents", "allow_ungated", "backend", "fprintd_available", "keep_alive",
		"mode", "presence_gate", "primary_agent", "session_active", "session_minutes"}
	if got := keysOf(m); !reflect.DeepEqual(got, want) {
		t.Fatalf("agent status --json keys changed:\n got %v\nwant %v", got, want)
	}
	if strings.Count(r.stdout, "\n") != 1 {
		t.Errorf("agent status --json must be a single line, got %q", r.stdout)
	}
}

func TestLogsJSONShapeIsStable(t *testing.T) {
	r := runBinary(t, "", "logs", "25", "--json")
	var rows []map[string]string
	if err := json.Unmarshal([]byte(r.stdout), &rows); err != nil {
		t.Fatalf("logs 25 --json is not a JSON array of objects: %v\n%q", err, r.stdout)
	}
	for _, row := range rows {
		if got := keysOfStr(row); !reflect.DeepEqual(got, []string{"message", "source", "time"}) {
			t.Fatalf("log row keys changed: %v", got)
		}
	}
}

func keysOfStr(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for key := range m {
		k = append(k, key)
	}
	sort.Strings(k)
	return k
}

func TestMCPStatusJSONKeySetIsStable(t *testing.T) {
	r := runBinary(t, "", "mcp", "status", "--json")
	var rows []map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &rows); err != nil {
		t.Fatalf("mcp status --json: %v\n%q", err, r.stdout)
	}
	if len(rows) == 0 {
		t.Fatal("no agents listed")
	}
	for _, row := range rows {
		for _, k := range []string{"name", "detected", "installed", "config"} {
			if _, ok := row[k]; !ok {
				t.Errorf("row %v missing %q", row["name"], k)
			}
		}
	}
	// Hermes must point at the file Hermes actually reads.
	for _, row := range rows {
		if row["name"] == "hermes" && !strings.HasSuffix(row["config"].(string), filepath.Join(".hermes", "config.yaml")) {
			t.Errorf("hermes config = %v, want .hermes/config.yaml", row["config"])
		}
	}
}

// `omaseal mcp` is a JSON-RPC stdio server: stdout must carry protocol and
// nothing else — no banner, no help, no styling.
func TestMCPServerStdoutIsProtocolOnly(t *testing.T) {
	req := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}` + "\n"
	for _, args := range [][]string{{"mcp"}, {"mcp", "serve"}} {
		r := runBinary(t, req, args...)
		lines := strings.Split(strings.TrimRight(r.stdout, "\n"), "\n")
		if len(lines) != 1 {
			t.Fatalf("omaseal %v: want exactly one response line, got %d:\n%q", args, len(lines), r.stdout)
		}
		var resp struct {
			ID     int `json:"id"`
			Result struct {
				Capabilities map[string]any `json:"capabilities"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(lines[0]), &resp); err != nil || resp.ID != 1 || resp.Result.Capabilities == nil {
			t.Fatalf("omaseal %v: not an initialize response: %v\n%q", args, err, lines[0])
		}
	}
}

// Piped output is never decorated: no ANSI, no glyphs, no banner.
func TestPipedOutputIsNeverDecorated(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--help"}, {"agent", "--help"}, {"doctor"}, {"ping"}, {"agent", "status"},
		{"mcp", "status"}, {"stats"}, {"manifest", "show"}, {"bogus-command"},
	} {
		r := runBinary(t, "", args...)
		all := r.stdout + r.stderr
		for _, bad := range []string{"\x1b[", "✓", "✗", "╭", "▟"} {
			if strings.Contains(all, bad) {
				t.Errorf("omaseal %v decorated piped output with %q:\n%s", args, bad, all)
			}
		}
	}
}

func TestAgentModeConfirmationStdoutIsStable(t *testing.T) {
	// Tightening needs no presence check, so this runs headless.
	r := runBinary(t, "", "agent", "mode", "lock")
	if r.stdout != "Agent mode set to lock.\n" || r.code != 0 {
		t.Fatalf("agent mode lock: stdout=%q code=%d stderr=%q", r.stdout, r.code, r.stderr)
	}
}

func TestRunWithoutDashDashKeepsHandlerError(t *testing.T) {
	r := runBinary(t, "", "run", "-e", "X=a/b")
	if r.code == 0 {
		t.Fatalf("run without a command must fail, got exit 0")
	}
}

// ── in-process, with a fake backend ────────────────────────────────────────

type cliFakeStore struct {
	items map[string]string
	list  []Item
}

func (f *cliFakeStore) Get(s, a string) (string, error) {
	v, ok := f.items[s+"/"+a]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}
func (f *cliFakeStore) Set(s, a, v string) error    { f.items[s+"/"+a] = v; return nil }
func (f *cliFakeStore) Delete(s, a string) error    { delete(f.items, s+"/"+a); return nil }
func (f *cliFakeStore) List(string) ([]Item, error) { return f.list, nil }

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	func() {
		defer func() { os.Stdout = old; w.Close() }()
		fn()
	}()
	return <-done
}

// viaCobra runs args through the real tree, and hands the translated argv to
// the same handler runLegacy would pick (selectStore is bypassed so the fake
// backend stays installed).
func viaCobra(t *testing.T, store Store, handlers map[string]func(), args ...string) string {
	t.Helper()
	oldStore, oldRun, oldArgs := currentStore, legacyRun, os.Args
	currentStore = store
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	legacyRun = func(argv []string) {
		os.Args = append([]string{"omaseal"}, argv...)
		h, ok := handlers[argv[0]]
		if !ok {
			t.Fatalf("no test handler for %q", argv[0])
		}
		h()
	}
	t.Cleanup(func() { currentStore, legacyRun, os.Args = oldStore, oldRun, oldArgs })
	return captureStdout(t, func() {
		root := newRootCmd()
		root.SilenceErrors, root.SilenceUsage = true, true
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	})
}

// A secret is printed raw: no newline added, no styling, no status line —
// whichever spelling reached the handler.
func TestSecretValuesPrintRawToStdout(t *testing.T) {
	const secret = "sk-test-0123456789 with spaces\tand\ttabs"
	fs := &cliFakeStore{items: map[string]string{"svc/acct": secret}}
	handlers := map[string]func(){"get": handleGet, "resolve": handleResolve}
	for _, args := range [][]string{
		{"get", "svc", "acct"},
		{"get", "omaseal://svc/acct"},
		{"get", "--resolve", "svc", "acct"},
		{"resolve", "svc", "acct"},
	} {
		if got := viaCobra(t, fs, handlers, args...); got != secret {
			t.Errorf("omaseal %v printed %q, want exactly the secret %q", args, got, secret)
		}
	}
}

func TestSetAndDelPrintOkOnPipe(t *testing.T) {
	fs := &cliFakeStore{items: map[string]string{"svc/acct": "v"}}
	handlers := map[string]func(){"del": handleDel}
	for _, name := range []string{"rm", "del", "delete"} {
		fs.items["svc/acct"] = "v"
		if got := viaCobra(t, fs, handlers, name, "svc", "acct"); got != "ok\n" {
			t.Errorf("omaseal %s stdout = %q, want %q", name, got, "ok\n")
		}
		if _, still := fs.items["svc/acct"]; still {
			t.Errorf("omaseal %s did not delete", name)
		}
	}
}

func TestListPlainAndJSONAreStable(t *testing.T) {
	now := time.Now()
	fs := &cliFakeStore{list: []Item{
		{Service: "openrouter", Account: "default", Label: "OpenRouter key", CreatedAt: now, UpdatedAt: now, Owned: true},
		{Service: "gh", Account: "token", Label: "GitHub", CreatedAt: now, UpdatedAt: now, Owned: true},
	}}
	handlers := map[string]func(){"list": handleList}

	wantPlain := "SERVICE     ACCOUNT  LABEL\nopenrouter  default  OpenRouter key\ngh          token    GitHub\n"
	for _, name := range []string{"ls", "list"} {
		got := viaCobra(t, fs, handlers, name)
		// Any later sort is the backend's business; compare as a set of lines.
		gl, wl := strings.Split(strings.TrimSpace(got), "\n"), strings.Split(strings.TrimSpace(wantPlain), "\n")
		sort.Strings(gl)
		sort.Strings(wl)
		if !reflect.DeepEqual(gl, wl) {
			t.Errorf("omaseal %s plain output drifted:\n got %q\nwant %q", name, got, wantPlain)
		}
	}

	for _, name := range []string{"ls", "list"} {
		got := viaCobra(t, fs, handlers, name, "--json")
		var items []Item
		if err := json.Unmarshal([]byte(got), &items); err != nil || len(items) != 2 {
			t.Errorf("omaseal %s --json: err=%v items=%d\n%s", name, err, len(items), got)
		}
		if strings.Count(got, "\n") != 1 {
			t.Errorf("omaseal %s --json must be one line, got %q", name, got)
		}
	}
}

func TestPrintErrorKeepsHistoricPlainFormat(t *testing.T) {
	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	printError("retrieving secret: ", errors.New("boom"))
	w.Close()
	os.Stderr = old
	b, _ := io.ReadAll(r)
	want := "error: retrieving secret: boom (code: unknown_error, help: omaseal doctor)\n"
	if string(b) != want {
		t.Fatalf("printError on a pipe = %q, want %q", b, want)
	}
}

// ── omaseal label / test (API-key labels + the test-engine CLI surface) ────
//
// `label` writes labels.json, `test` drives the tester and maps verdicts to
// the R4 exit contract (0 valid / 1 invalid / 2 could_not_test), `test --all`
// sweeps labeled items with NDJSON progress. Binary runs pin argv, exits and
// persisted file state; in-process runs pin egress behaviour against
// httptest where the request counter proves refusal paths never hit the wire.

// swapTestStore installs a fake backend for a handler test.
func swapTestStore(t *testing.T, s Store) {
	t.Helper()
	old := currentStore
	currentStore = s
	t.Cleanup(func() { currentStore = old })
}

// tempXDG points the state/config dirs at temp dirs — labels.json,
// tests.json, flags.json and the manifest all resolve inside them.
func tempXDG(t *testing.T) (stateHome, cfgHome string) {
	t.Helper()
	stateHome, cfgHome = t.TempDir(), t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	return stateHome, cfgHome
}

// writeManifestAt writes ai-manifest.txt under an XDG_CONFIG_HOME dir.
func writeManifestAt(t *testing.T, cfgHome, content string) {
	t.Helper()
	dir := filepath.Join(cfgHome, "omaseal")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ai-manifest.txt"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// runHandler invokes a legacy handler with argv set — the in-process half of
// runLegacy dispatch. Success paths only: handlers os.Exit on failure.
func runHandler(t *testing.T, h func(), argv ...string) string {
	t.Helper()
	old := os.Args
	os.Args = append([]string{"omaseal"}, argv...)
	t.Cleanup(func() { os.Args = old })
	return captureStdout(t, h)
}

// bulkFixture installs a cliFakeStore whose List is derived from the items
// map — runTestAll enumerates List, then TestSecret reads through the same
// store — and points XDG dirs at temp dirs.
func bulkFixture(t *testing.T, items map[string]string) *cliFakeStore {
	t.Helper()
	fs := &cliFakeStore{items: items}
	for k := range items {
		svc, acct, _ := strings.Cut(k, "/")
		fs.list = append(fs.list, Item{Service: svc, Account: acct})
	}
	swapTestStore(t, fs)
	tempXDG(t)
	return fs
}

func TestParseLabelFlagsValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"unknown provider", []string{"a", "b", "--provider", "madeup"}, "unknown provider"},
		{"empty provider", []string{"a", "b", "--provider="}, "--provider needs a value"},
		{"bad cf-auth", []string{"a", "b", "--cf-auth", "bearer"}, "global or token"},
		{"empty type", []string{"a", "b", "--type="}, "--type needs a value"},
		{"empty cf-email", []string{"a", "b", "--cf-email="}, "--cf-email needs a value"},
	} {
		if _, _, err := parseLabelFlags(tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: parseLabelFlags(%v) = %v, want error containing %q", tc.name, tc.args, err, tc.want)
		}
	}
	rest, lf, err := parseLabelFlags([]string{"svc", "acct", "--type", "api-key", "--provider", "cloudflare", "--cf-email", "ops@x", "--cf-auth", "global"})
	if err != nil {
		t.Fatalf("good flags: %v", err)
	}
	if !reflect.DeepEqual(rest, []string{"svc", "acct"}) ||
		!lf.typeSet || lf.typeVal != "api-key" ||
		!lf.provSet || lf.provVal != "cloudflare" ||
		!lf.mailSet || lf.mailVal != "ops@x" ||
		!lf.cfSet || lf.cfVal != "global" {
		t.Fatalf("parseLabelFlags good set: rest=%v lf=%+v", rest, lf)
	}
}

func TestLabelWritePrintClear(t *testing.T) {
	fs := &cliFakeStore{items: map[string]string{"svc/acct": "v"}}
	swapTestStore(t, fs)
	tempXDG(t)

	out := runHandler(t, handleLabel, "label", "svc", "acct", "--provider", "github")
	l := LabelFor("svc", "acct")
	if l == nil || l.Provider != "github" || l.Type != "api-key" {
		t.Fatalf("label write: %+v — a provider must imply type=api-key", l)
	}
	if !strings.Contains(out, "type=api-key") || !strings.Contains(out, "provider=github") {
		t.Errorf("label write echo: %q", out)
	}
	// Bare `label svc acct` prints the current labels.
	out = runHandler(t, handleLabel, "label", "svc", "acct")
	if !strings.Contains(out, "type=api-key") || !strings.Contains(out, "provider=github") {
		t.Errorf("label print: %q", out)
	}
	// Merge semantics: cf-* attrs land without clobbering type/provider.
	runHandler(t, handleLabel, "label", "svc", "acct", "--cf-email", "ops@x", "--cf-auth", "global")
	l = LabelFor("svc", "acct")
	if l == nil || l.Provider != "github" || l.Attr("cf_email") != "ops@x" || l.Attr("cf_auth") != "global" {
		t.Fatalf("merge: %+v", l)
	}
	// --clear removes the whole entry.
	runHandler(t, handleLabel, "label", "svc", "acct", "--clear")
	if LabelFor("svc", "acct") != nil {
		t.Fatal("--clear left a label behind")
	}
	out = runHandler(t, handleLabel, "label", "svc", "acct")
	if !strings.Contains(out, "no labels") {
		t.Errorf("print after clear: %q", out)
	}
}

func TestLabelsRefuseOnReplica(t *testing.T) {
	t.Setenv("OMASEAL_REPLICA", "1")
	if err := labelsWriteForbidden(); err == nil || codeFromError(err) != "replica_readonly" {
		t.Fatalf("env replica: err=%v, want replica_readonly", err)
	}
	t.Setenv("OMASEAL_REPLICA", "")
	swapTestStore(t, &nativeStore{replica: true})
	if err := labelsWriteForbidden(); err == nil || codeFromError(err) != "replica_readonly" {
		t.Fatalf("store replica: err=%v, want replica_readonly", err)
	}
}

func TestSetPassthroughLabels(t *testing.T) {
	fs := &cliFakeStore{items: map[string]string{}}
	swapTestStore(t, fs)
	tempXDG(t)
	disableAutoTest(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("ghp_seedtoken\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	oldStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = oldStdin })

	out := runHandler(t, handleSet, "set", "svc", "acct", "--provider", "github")
	if !strings.Contains(out, "ok") {
		t.Fatalf("set output: %q", out)
	}
	if fs.items["svc/acct"] != "ghp_seedtoken" {
		t.Fatalf("stored value: %q", fs.items["svc/acct"])
	}
	l := LabelFor("svc", "acct")
	if l == nil || l.Provider != "github" || l.Type != "api-key" {
		t.Fatalf("set --provider did not write the label: %+v", l)
	}
}

// Single-test verdicts map to R4 exits: 0 valid, 1 invalid, 2 could_not_test.
func TestRunTestOneMapsVerdictsToExitCodes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		want    int
		verdict string
	}{
		{"valid maps to 0", 200, 0, verdictValid},
		{"invalid maps to 1", 401, 1, verdictInvalid},
		{"could_not_test maps to 2", 503, 2, verdictCouldNotTest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ms := mockKeyring(t)
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			resetTestPace(t)
			srv, hits, _ := apiKeyServer(t, tc.status, `{}`)
			pointProvider(t, "openrouter", srv.URL)
			if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
				t.Fatal(err)
			}
			labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})
			var buf bytes.Buffer
			if code := runTestOne(&buf, "svc", "acct", false); code != tc.want {
				t.Fatalf("runTestOne exit = %d, want %d (out=%q)", code, tc.want, buf.String())
			}
			if !strings.Contains(buf.String(), tc.verdict) {
				t.Errorf("output %q missing verdict %q", buf.String(), tc.verdict)
			}
			if *hits != 1 {
				t.Errorf("egress hits = %d, want exactly 1", *hits)
			}
		})
	}
	t.Run("unlabeled maps to 2 without egress", func(t *testing.T) {
		ms := mockKeyring(t)
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		n := countEgress(t)
		_ = ms.set("svc", "acct", "sk-or-v1-x")
		var buf bytes.Buffer
		if code := runTestOne(&buf, "svc", "acct", false); code != 2 {
			t.Fatalf("exit = %d, want 2", code)
		}
		if *n != 0 {
			t.Errorf("provider_unsupported egressed %d requests", *n)
		}
	})
	t.Run("missing item maps to 2 without egress", func(t *testing.T) {
		mockKeyring(t)
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		n := countEgress(t)
		labelItem(t, "svc", "gone", ItemLabels{Type: "api-key", Provider: "github"})
		var buf bytes.Buffer
		if code := runTestOne(&buf, "svc", "gone", false); code != 2 {
			t.Fatalf("exit = %d, want 2", code)
		}
		if *n != 0 {
			t.Errorf("item_missing egressed %d requests", *n)
		}
	})
}

// Manifest DENY refuses a test before any egress — a verdict alone leaks key
// existence and validity (KTD4).
func TestRunTestOneDenyRefusesBeforeEgress(t *testing.T) {
	ms := mockKeyring(t)
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	writeManifestAt(t, cfgHome, "DENY svc/acct\n")
	n := countEgress(t)
	_ = ms.set("svc", "acct", "sk-or-v1-x")
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	var buf bytes.Buffer
	if code := runTestOne(&buf, "svc", "acct", false); code != 2 {
		t.Fatalf("DENY single: exit = %d, want 2", code)
	}
	if *n != 0 {
		t.Fatalf("DENY single egressed %d requests", *n)
	}
	buf.Reset()
	if code := runTestOne(&buf, "svc", "acct", true); code != 2 {
		t.Fatalf("DENY --json: exit = %d, want 2", code)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &v); err != nil {
		t.Fatalf("DENY --json not JSON: %v\n%q", err, buf.String())
	}
	if v["verdict"] != verdictCouldNotTest || v["code"] != "manifest_denied" {
		t.Errorf("DENY --json line: %v", v)
	}
	if *n != 0 {
		t.Fatalf("DENY --json egressed %d requests", *n)
	}
}

// `test --json` on a single item is exactly the R14 verdict object — the
// panel's row action parses these keys.
func TestRunTestOneJSONShape(t *testing.T) {
	ms := mockKeyring(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	resetTestPace(t)
	srv, _, _ := apiKeyServer(t, 200, `{}`)
	pointProvider(t, "openrouter", srv.URL)
	_ = ms.set("svc", "acct", "sk-or-v1-x")
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	var buf bytes.Buffer
	if code := runTestOne(&buf, "svc", "acct", true); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("want exactly one JSON line, got %d: %q", len(lines), buf.String())
	}
	var v struct {
		Verdict      string    `json:"verdict"`
		Provider     string    `json:"provider"`
		ReasonClass  string    `json:"reason_class"`
		RetryAfterMS int64     `json:"retry_after_ms"`
		TestedAt     time.Time `json:"tested_at"`
		Cached       bool      `json:"cached"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &v); err != nil {
		t.Fatalf("not JSON: %v\n%q", err, lines[0])
	}
	if v.Verdict != verdictValid || v.Provider != "openrouter" || v.ReasonClass != "" || v.TestedAt.IsZero() || v.Cached {
		t.Errorf("verdict object drifted: %+v", v)
	}
}

// Bulk exit precedence: any could_not_test → 2, else any invalid → 1, else 0.
func TestRunTestAllMixedVerdictsExitPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name       string
		gh, or, gq int
		want       int
		counts     map[string]int
	}{
		{"all valid", 200, 200, 200, 0, map[string]int{"valid": 3}},
		{"valid+invalid", 200, 401, 200, 1, map[string]int{"valid": 2, "invalid": 1}},
		{"mixed incl could_not_test", 200, 401, 503, 2, map[string]int{"valid": 1, "invalid": 1, "could_not_test": 1}},
		{"could_not_test alone", 200, 200, 503, 2, map[string]int{"valid": 2, "could_not_test": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ghSrv, _, _ := apiKeyServer(t, tc.gh, `{}`)
			orSrv, _, _ := apiKeyServer(t, tc.or, `{}`)
			gqSrv, _, _ := apiKeyServer(t, tc.gq, `{}`)
			pointProvider(t, "github", ghSrv.URL)
			pointProvider(t, "openrouter", orSrv.URL)
			pointProvider(t, "groq", gqSrv.URL)
			resetTestPace(t)
			bulkFixture(t, map[string]string{
				"gh/a": "ghp_aaa", "or/b": "sk-or-v1-bbb", "gq/c": "gsk_ccc",
				"plain/x": "not-a-key", // unlabeled: skipped
			})
			labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})
			labelItem(t, "or", "b", ItemLabels{Type: "api-key", Provider: "openrouter"})
			labelItem(t, "gq", "c", ItemLabels{Type: "api-key", Provider: "groq"})
			// Stale label — the item is gone from the store; it must not
			// count toward total.
			labelItem(t, "ghost", "gone", ItemLabels{Type: "api-key", Provider: "github"})

			var buf bytes.Buffer
			if code := runTestAll(&buf, "", 0, true); code != tc.want {
				t.Fatalf("runTestAll exit = %d, want %d\n%s", code, tc.want, buf.String())
			}
			lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
			if len(lines) != 4 {
				t.Fatalf("want 3 progress + 1 summary line, got %d:\n%s", len(lines), buf.String())
			}
			for i, line := range lines[:3] {
				var p testProgress
				if err := json.Unmarshal([]byte(line), &p); err != nil || p.Type != "progress" {
					t.Fatalf("line %d not a progress object: %v\n%q", i, err, line)
				}
				if p.Of != 3 || p.N != i+1 {
					t.Errorf("line %d counters n=%d of=%d", i, p.N, p.Of)
				}
			}
			var s testAllSummary
			if err := json.Unmarshal([]byte(lines[3]), &s); err != nil {
				t.Fatalf("summary not JSON: %v\n%q", err, lines[3])
			}
			if s.Type != "summary" || s.Total != 3 || s.Completed != 3 || s.Interrupted {
				t.Fatalf("summary: %+v", s)
			}
			if !reflect.DeepEqual(s.CountsByVerdict, tc.counts) {
				t.Errorf("counts = %v, want %v", s.CountsByVerdict, tc.counts)
			}
		})
	}
}

func TestRunTestAllExcludesDenied(t *testing.T) {
	ghSrv, ghHits, _ := apiKeyServer(t, 200, `{}`)
	pointProvider(t, "github", ghSrv.URL)
	resetTestPace(t)
	bulkFixture(t, map[string]string{"gh/a": "ghp_a", "denied/k": "ghp_d"})
	_, cfgHome := tempXDG(t)
	writeManifestAt(t, cfgHome, "DENY denied/*\n")
	labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})
	labelItem(t, "denied", "k", ItemLabels{Type: "api-key", Provider: "github"})

	var buf bytes.Buffer
	if code := runTestAll(&buf, "", 0, true); code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, buf.String())
	}
	if *ghHits != 1 {
		t.Errorf("egress hits = %d, want exactly 1 (denied never egresses)", *ghHits)
	}
	if strings.Contains(buf.String(), "denied") {
		t.Errorf("denied item surfaced in output:\n%s", buf.String())
	}
	var s testAllSummary
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &s); err != nil || s.Total != 1 {
		t.Fatalf("summary = %+v err=%v, want total 1", s, err)
	}
}

func TestRunTestAllProviderFilter(t *testing.T) {
	ghSrv, ghHits, _ := apiKeyServer(t, 200, `{}`)
	orSrv, orHits, _ := apiKeyServer(t, 200, `{}`)
	pointProvider(t, "github", ghSrv.URL)
	pointProvider(t, "openrouter", orSrv.URL)
	resetTestPace(t)
	bulkFixture(t, map[string]string{"gh/a": "ghp_a", "or/b": "sk-or-v1-b"})
	labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})
	labelItem(t, "or", "b", ItemLabels{Type: "api-key", Provider: "openrouter"})

	var buf bytes.Buffer
	if code := runTestAll(&buf, "github", 0, true); code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, buf.String())
	}
	if *ghHits != 1 || *orHits != 0 {
		t.Errorf("--provider github: gh=%d or=%d hits, want 1 and 0", *ghHits, *orHits)
	}
	var p testProgress
	if err := json.Unmarshal([]byte(strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")[0]), &p); err != nil ||
		p.Provider != "github" || p.Service != "gh" {
		t.Fatalf("progress line: %+v", p)
	}
}

func TestRunTestAllMarksFlaggedItems(t *testing.T) {
	srv, _, _ := apiKeyServer(t, 200, `{}`)
	pointProvider(t, "github", srv.URL)
	resetTestPace(t)
	bulkFixture(t, map[string]string{"gh/a": "ghp_a"})
	labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})
	if err := updateFlags(func(m map[string]RotationFlag) {
		m[statKey("gh", "a")] = RotationFlag{FlaggedAt: time.Now().UTC(), FlaggedBy: "cli"}
	}); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if code := runTestAll(&buf, "", 0, true); code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, buf.String())
	}
	var p testProgress
	line := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")[0]
	if err := json.Unmarshal([]byte(line), &p); err != nil || !p.Flagged {
		t.Fatalf("flagged item must carry flagged:true in progress: %+v err=%v", p, err)
	}
}

// A re-run inside the freshness TTL serves cached verdicts — no re-egress —
// so a bulk run interrupted by a store lock resumes where it stopped (KTD5).
func TestRunTestAllResumesFromCache(t *testing.T) {
	srv, hits, _ := apiKeyServer(t, 200, `{}`)
	pointProvider(t, "github", srv.URL)
	resetTestPace(t)
	bulkFixture(t, map[string]string{"gh/a": "ghp_a", "gh/b": "ghp_b"})
	labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})
	labelItem(t, "gh", "b", ItemLabels{Type: "api-key", Provider: "github"})

	var buf bytes.Buffer
	if code := runTestAll(&buf, "", 0, true); code != 0 {
		t.Fatalf("first run exit = %d\n%s", code, buf.String())
	}
	if *hits != 2 {
		t.Fatalf("first run egress = %d, want 2", *hits)
	}
	buf.Reset()
	if code := runTestAll(&buf, "", 0, true); code != 0 {
		t.Fatalf("resume exit = %d\n%s", code, buf.String())
	}
	if *hits != 2 {
		t.Errorf("resume re-egressed: hits = %d, want 2 total", *hits)
	}
	for _, line := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")[:2] {
		var p testProgress
		if err := json.Unmarshal([]byte(line), &p); err != nil || !p.Cached {
			t.Errorf("resume line not cached: %+v", p)
		}
	}
}

// A mid-run lock stops scheduling and reports interrupted — a clean exit 2,
// not a crash (KTD5).
func TestRunTestAllInterruptedOnLock(t *testing.T) {
	bulkFixture(t, map[string]string{"gh/a": "ghp_a", "gh/b": "ghp_b"})
	labelItem(t, "gh", "a", ItemLabels{Type: "api-key", Provider: "github"})
	labelItem(t, "gh", "b", ItemLabels{Type: "api-key", Provider: "github"})
	ms := &memStore{m: map[string]string{}, err: errNativeLocked}
	oldG := storeGet
	storeGet = ms.get
	t.Cleanup(func() { storeGet = oldG })

	var buf bytes.Buffer
	var code int
	errOut := captureStderr(t, func() {
		code = runTestAll(&buf, "", 0, true)
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2\n%s", code, buf.String())
	}
	if !strings.Contains(errOut, "code: locked") {
		t.Fatalf("stderr dropped the interrupt cause: %q", errOut)
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	var s testAllSummary
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &s); err != nil || s.Type != "summary" || !s.Interrupted || s.Total != 2 {
		t.Fatalf("interrupted summary = %+v err=%v", s, err)
	}
}

func TestLabelSuggestProposalsAndApply(t *testing.T) {
	fs := &cliFakeStore{
		items: map[string]string{
			"gh/tok":          "ghp_abcdef",
			"or/key":          "sk-or-v1-zzzz",
			"denied/k":        "ghp_secret",
			"plain/x":         "not-a-key",
			"already/labeled": "ghp_old",
		},
		list: []Item{
			{Service: "gh", Account: "tok"}, {Service: "or", Account: "key"},
			{Service: "denied", Account: "k"}, {Service: "plain", Account: "x"},
			{Service: "already", Account: "labeled"},
			// In the store's List but unreadable — the locked-items case.
			{Service: "locked", Account: "item"},
		},
	}
	swapTestStore(t, fs)
	_, cfgHome := tempXDG(t)
	writeManifestAt(t, cfgHome, "DENY denied/*\n")
	labelItem(t, "already", "labeled", ItemLabels{Type: "api-key", Provider: "github"})

	var buf bytes.Buffer
	if code := runLabelSuggest(false, &buf); code != 0 {
		t.Fatalf("suggest: %d\n%s", code, buf.String())
	}
	out := buf.String()
	for _, want := range []string{"gh/tok → github", "or/key → openrouter"} {
		if !strings.Contains(out, want) {
			t.Errorf("suggest output missing %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"ghp_", "sk-or-v1", "denied/k"} {
		if strings.Contains(out, bad) {
			t.Errorf("suggest output leaked %q:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "2 proposal(s)") ||
		!strings.Contains(out, "1 already-labeled") ||
		!strings.Contains(out, "1 denied") ||
		!strings.Contains(out, "1 unreadable") {
		t.Errorf("suggest counts: %q", out)
	}
	if LabelFor("gh", "tok") != nil {
		t.Fatal("suggest without --apply must not write labels")
	}

	buf.Reset()
	if code := runLabelSuggest(true, &buf); code != 0 {
		t.Fatalf("suggest --apply: %d\n%s", code, buf.String())
	}
	for svc, acct := range map[string]string{"gh": "tok", "or": "key"} {
		l := LabelFor(svc, acct)
		if l == nil || l.Type != "api-key" {
			t.Errorf("apply: %s/%s label = %+v", svc, acct, l)
		}
	}
	if l := LabelFor("gh", "tok"); l == nil || l.Provider != "github" {
		t.Errorf("gh/tok provider = %+v", l)
	}
	if l := LabelFor("or", "key"); l == nil || l.Provider != "openrouter" {
		t.Errorf("or/key provider = %+v", l)
	}
	if LabelFor("denied", "k") != nil {
		t.Error("apply labeled a DENY item")
	}
	buf.Reset()
	if code := runLabelSuggest(false, &buf); code != 0 || !strings.Contains(buf.String(), "0 proposal(s)") {
		t.Errorf("post-apply suggest: code=%d out=%q", code, buf.String())
	}
}

func TestItemLabelTextComposesBadges(t *testing.T) {
	twoDaysAgo := time.Now().Add(-48 * time.Hour)
	it := Item{
		Service: "gh", Account: "a",
		RotationFlagged: true, Label: "work key",
		Type: "api-key", Provider: "github",
		LastTestVerdict: verdictValid, LastTestAt: &twoDaysAgo,
	}
	got := itemLabelText(it)
	for _, want := range []string{"[ROTATE]", "work key", "[api-key:github]", "[ok 2d]"} {
		if !strings.Contains(got, want) {
			t.Errorf("itemLabelText = %q, missing %q", got, want)
		}
	}
	if got := itemLabelText(Item{Type: "api-key", Provider: "groq",
		LastTestVerdict: verdictInvalid, LastTestAt: &twoDaysAgo}); got != "[api-key:groq] [bad 2d]" {
		t.Errorf("invalid badge = %q, want %q", got, "[api-key:groq] [bad 2d]")
	}
	if got := itemLabelText(Item{Provider: "github"}); got != "[key:github]" {
		t.Errorf("provider-only badge = %q", got)
	}
	if got := itemLabelText(Item{Label: "plain"}); got != "plain" {
		t.Errorf("unlabeled item = %q, want the label alone", got)
	}
}

func TestDeleteClearsLabelAndTestSidecars(t *testing.T) {
	fs := &cliFakeStore{items: map[string]string{"svc/acct": "v"}}
	swapTestStore(t, fs)
	tempXDG(t)
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "github"})
	if err := updateTestResults(func(m map[string]TestResult) {
		m[statKey("svc", "acct")] = TestResult{Verdict: verdictValid, TestedAt: time.Now().UTC()}
	}); err != nil {
		t.Fatal(err)
	}
	runHandler(t, handleDel, "del", "svc", "acct")
	if LabelFor("svc", "acct") != nil {
		t.Error("del left a labels.json entry")
	}
	if TestResultFor("svc", "acct") != nil {
		t.Error("del left a tests.json entry")
	}
	if _, still := fs.items["svc/acct"]; still {
		t.Error("del did not remove the item")
	}
}

// ── compiled-binary coverage ──────────────────────────────────────────────

// writeSidecarFile drops a labels.json/tests.json/flags.json into a binary
// test HOME at the path the engine resolves under XDG_STATE_HOME.
func writeSidecarFile(t *testing.T, home, name, content string) {
	t.Helper()
	dir := filepath.Join(home, "s", "omaseal")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readSidecarFile(t *testing.T, home, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, "s", "omaseal", name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(b)
}

// writeManifestHome writes ai-manifest.txt into a binary test HOME.
func writeManifestHome(t *testing.T, home, content string) {
	t.Helper()
	dir := filepath.Join(home, "c", "omaseal")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ai-manifest.txt"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// seedNativeStoreHome initialises a real native store inside a binary test
// HOME — files only, no daemon — and leaves a live session in the runtime
// dir so spawned omaseal processes unlock reads without a TTY. The HOME also
// gets backend=native in its config: the spawned process defaults to
// secretservice on Linux (CI), which would ignore the seeded store and hang
// connecting to a session bus that does not exist.
func seedNativeStoreHome(t *testing.T, home string, items map[string]string) {
	t.Helper()
	cfgDir := filepath.Join(home, "c", "omaseal")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"),
		[]byte(`{"backend":"native"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newNativeStoreAt(filepath.Join(home, "s", "omaseal", "native"),
		filepath.Join(home, "rt", "omaseal"))
	s.prompt = func(string) (string, error) { return "test-passphrase", nil }
	stubTTY(t, true)
	if err := s.ensureInit(); err != nil {
		t.Fatalf("seed init: %v", err)
	}
	for k, v := range items {
		svc, acct, _ := strings.Cut(k, "/")
		if err := s.Set(svc, acct, v); err != nil {
			t.Fatalf("seed set %s: %v", k, err)
		}
	}
}

func TestLabelBinaryRoundTrip(t *testing.T) {
	home := t.TempDir()
	r := runBinaryHome(t, home, "", nil, "label", "svc", "acct", "--provider", "github")
	if r.code != 0 || !strings.Contains(r.stdout, "provider=github") {
		t.Fatalf("label write: code=%d stdout=%q stderr=%q", r.code, r.stdout, r.stderr)
	}
	// The label file lands under XDG_STATE_HOME/omaseal.
	labels := readSidecarFile(t, home, "labels.json")
	if !strings.Contains(labels, "github") {
		t.Fatalf("labels.json = %q", labels)
	}
	r = runBinaryHome(t, home, "", nil, "label", "svc", "acct")
	if r.code != 0 || !strings.Contains(r.stdout, "svc/acct: type=api-key provider=github") {
		t.Fatalf("label print: %q code=%d", r.stdout, r.code)
	}
	r = runBinaryHome(t, home, "", nil, "label", "svc", "acct", "--clear")
	if r.code != 0 {
		t.Fatalf("label clear: code=%d stderr=%q", r.code, r.stderr)
	}
	r = runBinaryHome(t, home, "", nil, "label", "svc", "acct")
	if !strings.Contains(r.stdout, "no labels") {
		t.Fatalf("print after clear: %q", r.stdout)
	}
	// Usage errors exit 2.
	for _, args := range [][]string{
		{"label"},
		{"label", "svc", "acct", "--provider", "madeup"},
		{"label", "svc", "acct", "--cf-auth", "bearer"},
		{"label", "--suggest", "svc"},
	} {
		r = runBinaryHome(t, home, "", nil, args...)
		if r.code != 2 {
			t.Errorf("omaseal %v: code=%d, want 2", args, r.code)
		}
	}
}

func TestLabelReplicaRefusesWrite(t *testing.T) {
	home := t.TempDir()
	r := runBinaryHome(t, home, "", []string{"OMASEAL_REPLICA=1"}, "label", "svc", "acct", "--provider", "github")
	if r.code != 1 || !strings.Contains(r.stderr, "replica_readonly") {
		t.Fatalf("replica label: code=%d stderr=%q", r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(home, "s", "omaseal", "labels.json")); !os.IsNotExist(err) {
		t.Error("replica wrote labels.json")
	}
}

// Cached verdicts map to R4 exits through the real binary. The store is
// seeded because freshness now verifies the live credential fingerprint.
func TestTestSingleBinaryExitCodes(t *testing.T) {
	home := t.TempDir()
	seedNativeStoreHome(t, home, map[string]string{
		"ok/acct":    "ghp_ok",
		"bad/acct":   "ghp_bad",
		"flaky/acct": "ghp_flaky",
	})
	now := time.Now().UTC().Format(time.RFC3339)
	writeSidecarFile(t, home, "labels.json", `{
		"ok/acct": {"type": "api-key", "provider": "github"},
		"bad/acct": {"type": "api-key", "provider": "github"},
		"flaky/acct": {"type": "api-key", "provider": "github"}
	}`)
	writeSidecarFile(t, home, "tests.json", fmt.Sprintf(`{
		"ok/acct": {"verdict": "valid", "provider": "github", "tested_at": %q, "credential_fingerprint": %q},
		"bad/acct": {"verdict": "invalid", "reason_class": "auth_rejected", "provider": "github", "tested_at": %q, "credential_fingerprint": %q},
		"flaky/acct": {"verdict": "could_not_test", "reason_class": "rate_limited", "retry_after_ms": 2000, "provider": "github", "tested_at": %q, "credential_fingerprint": %q}
	}`, now, credentialFingerprint("ghp_ok"), now, credentialFingerprint("ghp_bad"), now, credentialFingerprint("ghp_flaky")))

	r := runBinaryHome(t, home, "", nil, "test", "ok", "acct", "--json")
	if r.code != 0 {
		t.Fatalf("valid: code=%d stderr=%q", r.code, r.stderr)
	}
	var v struct {
		Verdict  string    `json:"verdict"`
		Provider string    `json:"provider"`
		TestedAt time.Time `json:"tested_at"`
		Cached   bool      `json:"cached"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(r.stdout)), &v); err != nil ||
		v.Verdict != "valid" || v.Provider != "github" || !v.Cached || v.TestedAt.IsZero() {
		t.Fatalf("valid --json line: err=%v v=%+v raw=%q", err, v, r.stdout)
	}
	if strings.Count(strings.TrimSpace(r.stdout), "\n") != 0 {
		t.Errorf("--json must be a single line: %q", r.stdout)
	}
	r = runBinaryHome(t, home, "", nil, "test", "bad", "acct")
	if r.code != 1 || !strings.Contains(r.stdout, "invalid") {
		t.Fatalf("invalid: code=%d stdout=%q", r.code, r.stdout)
	}
	r = runBinaryHome(t, home, "", nil, "test", "flaky", "acct")
	if r.code != 2 || !strings.Contains(r.stdout, "could_not_test") {
		t.Fatalf("could_not_test: code=%d stdout=%q", r.code, r.stdout)
	}
	r = runBinaryHome(t, home, "", nil, "test", "nolabel", "acct")
	if r.code != 2 || !strings.Contains(r.stdout, "could_not_test") || !strings.Contains(r.stdout, "provider_unsupported") {
		t.Fatalf("unlabeled: code=%d stdout=%q stderr=%q", r.code, r.stdout, r.stderr)
	}
	// DENY refuses the single test.
	writeManifestHome(t, home, "DENY ok/acct\n")
	r = runBinaryHome(t, home, "", nil, "test", "ok", "acct")
	if r.code != 2 || !strings.Contains(r.stderr, "manifest_denied") {
		t.Fatalf("denied: code=%d stderr=%q", r.code, r.stderr)
	}
}

// `test --all` on a seeded store: enumeration, DENY exclusion, stale-label
// pruning, a live format_mismatch verdict (no egress), NDJSON shape, and the
// verdict-precedence exit.
func TestTestAllBinaryMixedVerdicts(t *testing.T) {
	home := t.TempDir()
	seedNativeStoreHome(t, home, map[string]string{
		"gh/one":      "ghp_aaa",
		"gh/two":      "ghp_bbb",
		"or/key":      "sk-or-v1-ccc",
		"cf/key":      "not-a-cf-prefix", // live run → format_mismatch, no egress
		"denied/k":    "ghp_denied",
		"unlabeled/x": "v",
	})
	now := time.Now().UTC().Format(time.RFC3339)
	writeSidecarFile(t, home, "labels.json", `{
		"gh/one": {"type": "api-key", "provider": "github"},
		"gh/two": {"type": "api-key", "provider": "github"},
		"or/key": {"type": "api-key", "provider": "openrouter"},
		"cf/key": {"type": "api-key", "provider": "cloudflare"},
		"denied/k": {"type": "api-key", "provider": "github"},
		"ghost/gone": {"type": "api-key", "provider": "github"}
	}`)
	writeSidecarFile(t, home, "tests.json", fmt.Sprintf(`{
		"gh/one": {"verdict": "valid", "provider": "github", "tested_at": %q, "credential_fingerprint": %q},
		"gh/two": {"verdict": "valid", "provider": "github", "tested_at": %q, "credential_fingerprint": %q},
		"or/key": {"verdict": "valid", "provider": "openrouter", "tested_at": %q, "credential_fingerprint": %q}
	}`, now, credentialFingerprint("ghp_aaa"), now, credentialFingerprint("ghp_bbb"), now, credentialFingerprint("sk-or-v1-ccc")))
	writeManifestHome(t, home, "DENY denied/*\n")

	r := runBinaryHome(t, home, "", nil, "test", "--all", "--json")
	// candidates: gh/one, gh/two, or/key (cached valid) + cf/key (live
	// format_mismatch → could_not_test) → exit 2.
	if r.code != 2 {
		t.Fatalf("test --all: code=%d\n%s%s", r.code, r.stdout, r.stderr)
	}
	lines := strings.Split(strings.TrimRight(r.stdout, "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("want 4 progress + 1 summary, got %d:\n%s", len(lines), r.stdout)
	}
	var s testAllSummary
	if err := json.Unmarshal([]byte(lines[4]), &s); err != nil {
		t.Fatalf("summary not JSON: %v\n%q", err, lines[4])
	}
	if s.Type != "summary" || s.Total != 4 || s.Completed != 4 || s.Interrupted {
		t.Fatalf("summary: %+v", s)
	}
	want := map[string]int{"valid": 3, "could_not_test": 1}
	if !reflect.DeepEqual(s.CountsByVerdict, want) {
		t.Fatalf("counts = %v, want %v", s.CountsByVerdict, want)
	}
	for i, line := range lines[:4] {
		var p testProgress
		if err := json.Unmarshal([]byte(line), &p); err != nil || p.Type != "progress" || p.N != i+1 || p.Of != 4 {
			t.Fatalf("progress line %d: %+v err=%v", i, p, err)
		}
	}
	if strings.Contains(r.stdout, "denied/k") || strings.Contains(r.stdout, "ghost/gone") || strings.Contains(r.stdout, "unlabeled") {
		t.Errorf("excluded items surfaced:\n%s", r.stdout)
	}
	// --provider filter narrows the sweep.
	r = runBinaryHome(t, home, "", nil, "test", "--all", "--provider", "github", "--json")
	if r.code != 0 {
		t.Fatalf("--provider github: code=%d\n%s", r.code, r.stdout)
	}
	lines = strings.Split(strings.TrimRight(r.stdout, "\n"), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &s); err != nil || s.Total != 2 || s.Completed != 2 {
		t.Fatalf("filtered summary: %+v lines=%d", s, len(lines))
	}
	// Usage errors.
	for _, args := range [][]string{
		{"test"},
		{"test", "--stale", "svc", "acct"},
		{"test", "--all", "svc", "acct"},
		{"test", "svc", "acct", "--provider", "github"},
		{"test", "--all", "--limit", "0"},
		{"test", "--all", "--provider", "madeup"},
	} {
		r = runBinaryHome(t, home, "", nil, args...)
		if r.code != 2 {
			t.Errorf("omaseal %v: code=%d, want 2", args, r.code)
		}
	}
}

func TestLsShowsTestBadges(t *testing.T) {
	home := t.TempDir()
	seedNativeStoreHome(t, home, map[string]string{
		"gh/a":    "ghp_a",
		"plain/x": "v",
	})
	now := time.Now().UTC().Format(time.RFC3339)
	writeSidecarFile(t, home, "labels.json", `{"gh/a": {"type": "api-key", "provider": "github"}}`)
	writeSidecarFile(t, home, "tests.json", fmt.Sprintf(`{"gh/a": {"verdict": "invalid", "reason_class": "auth_rejected", "provider": "github", "tested_at": %q}}`, now))

	r := runBinaryHome(t, home, "", nil, "ls")
	if r.code != 0 {
		t.Fatalf("ls: code=%d stderr=%q", r.code, r.stderr)
	}
	// Piped output: the plain word form of the badge.
	for _, want := range []string{"[api-key:github]", "[bad <1m]"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("ls badge missing %q:\n%s", want, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "plain/x  [") {
		t.Errorf("unlabeled item gained a badge:\n%s", r.stdout)
	}
}

func TestDeleteClearsSidecarsBinary(t *testing.T) {
	home := t.TempDir()
	seedNativeStoreHome(t, home, map[string]string{"svc/acct": "v", "keep/k": "v"})
	now := time.Now().UTC().Format(time.RFC3339)
	writeSidecarFile(t, home, "labels.json", `{
		"svc/acct": {"type": "api-key", "provider": "github"},
		"keep/k": {"type": "api-key", "provider": "github"}
	}`)
	writeSidecarFile(t, home, "tests.json", fmt.Sprintf(`{
		"svc/acct": {"verdict": "valid", "provider": "github", "tested_at": %q},
		"keep/k": {"verdict": "valid", "provider": "github", "tested_at": %q}
	}`, now, now))

	r := runBinaryHome(t, home, "", nil, "rm", "svc", "acct")
	if r.code != 0 {
		t.Fatalf("rm: code=%d stderr=%q", r.code, r.stderr)
	}
	labels := readSidecarFile(t, home, "labels.json")
	if strings.Contains(labels, "svc/acct") || !strings.Contains(labels, "keep/k") {
		t.Fatalf("labels.json after rm = %q", labels)
	}
	tests := readSidecarFile(t, home, "tests.json")
	if strings.Contains(tests, "svc/acct") || !strings.Contains(tests, "keep/k") {
		t.Fatalf("tests.json after rm = %q", tests)
	}
}

func TestSetProviderWritesLabelBinary(t *testing.T) {
	home := t.TempDir()
	seedNativeStoreHome(t, home, nil)
	// Not a GitHub token prefix: the auto-test returns format_mismatch with
	// no network egress while still exercising save-time validation.
	r := runBinaryHome(t, home, "not-a-gh-token\n", nil, "set", "svc", "acct", "--provider", "github")
	if r.code != 0 {
		t.Fatalf("set: code=%d stderr=%q", r.code, r.stderr)
	}
	labels := readSidecarFile(t, home, "labels.json")
	if !strings.Contains(labels, `"svc/acct"`) || !strings.Contains(labels, "github") || !strings.Contains(labels, "api-key") {
		t.Fatalf("labels.json = %q", labels)
	}
	r = runBinaryHome(t, home, "", nil, "label", "svc", "acct")
	if !strings.Contains(r.stdout, "provider=github") {
		t.Fatalf("label print after set: %q", r.stdout)
	}
}

func TestLabelSuggestBinary(t *testing.T) {
	home := t.TempDir()
	seedNativeStoreHome(t, home, map[string]string{
		"gh/tok":   "ghp_abcdef",
		"or/key":   "sk-or-v1-zzzz",
		"denied/k": "ghp_secret",
		"plain/x":  "not-a-key",
	})
	writeManifestHome(t, home, "DENY denied/*\n")

	r := runBinaryHome(t, home, "", nil, "label", "--suggest")
	if r.code != 0 {
		t.Fatalf("suggest: code=%d stderr=%q", r.code, r.stderr)
	}
	for _, want := range []string{"gh/tok → github", "or/key → openrouter", "2 proposal(s)", "1 denied"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("suggest missing %q:\n%s", want, r.stdout)
		}
	}
	for _, bad := range []string{"ghp_", "sk-or-v1", "denied/k"} {
		if strings.Contains(r.stdout, bad) {
			t.Errorf("suggest leaked %q:\n%s", bad, r.stdout)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "s", "omaseal", "labels.json")); !os.IsNotExist(err) {
		t.Error("suggest without --apply wrote labels.json")
	}
	r = runBinaryHome(t, home, "", nil, "label", "--suggest", "--apply")
	if r.code != 0 {
		t.Fatalf("suggest --apply: code=%d stderr=%q", r.code, r.stderr)
	}
	labels := readSidecarFile(t, home, "labels.json")
	for _, want := range []string{`"gh/tok"`, `"or/key"`, "github", "openrouter"} {
		if !strings.Contains(labels, want) {
			t.Errorf("applied labels.json missing %q: %s", want, labels)
		}
	}
	if strings.Contains(labels, "denied") {
		t.Errorf("applied labels include the DENY item: %s", labels)
	}
	// A second suggest finds everything already labeled.
	r = runBinaryHome(t, home, "", nil, "label", "--suggest")
	if !strings.Contains(r.stdout, "0 proposal(s)") {
		t.Errorf("post-apply suggest: %q", r.stdout)
	}
}
