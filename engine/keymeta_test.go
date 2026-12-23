package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// stubSidecars points labels.json and tests.json at per-test temp files —
// the same seam pattern as stubFlagsFile.
func stubSidecars(t *testing.T) (labelsP, testsP string) {
	t.Helper()
	dir := t.TempDir()
	labelsP = filepath.Join(dir, "labels.json")
	testsP = filepath.Join(dir, "tests.json")
	oldL, oldT := labelsFile, testsFile
	labelsFile = func() (string, error) { return labelsP, nil }
	testsFile = func() (string, error) { return testsP, nil }
	t.Cleanup(func() { labelsFile, testsFile = oldL, oldT })
	return labelsP, testsP
}

func TestLabelsRoundTrip(t *testing.T) {
	stubSidecars(t)
	labels, err := loadLabels()
	if err != nil || len(labels) != 0 {
		t.Fatalf("load empty: labels=%v err=%v", labels, err)
	}
	if err := updateLabels(func(m map[string]ItemLabels) {
		m[statKey("svc", "acct")] = ItemLabels{
			Type:     "api-key",
			Provider: "cloudflare",
			Attrs:    map[string]string{"cf_auth": "global", "cf_email": "ops@example.com"},
		}
	}); err != nil {
		t.Fatalf("updateLabels: %v", err)
	}
	l := LabelFor("svc", "acct")
	if l == nil || l.Type != "api-key" || l.Provider != "cloudflare" {
		t.Fatalf("round-trip mismatch: %+v", l)
	}
	if l.Attr("cf_auth") != "global" || l.Attr("cf_email") != "ops@example.com" {
		t.Fatalf("attrs mismatch: %+v", l.Attrs)
	}
	if LabelFor("svc", "other") != nil {
		t.Fatal("phantom label for unlabeled item")
	}
	var nilLabel *ItemLabels
	if nilLabel.Attr("x") != "" {
		t.Fatal("Attr on nil label must be empty")
	}
}

func TestTestResultRoundTrip(t *testing.T) {
	stubSidecars(t)
	expiry := time.Now().UTC().Add(72 * time.Hour).Truncate(time.Second)
	res := TestResult{
		Verdict:      verdictInvalid,
		ReasonClass:  reasonAuthRejected,
		Provider:     "github",
		RetryAfterMS: 2500,
		TestedAt:     time.Now().UTC().Truncate(time.Second),
		KeyExpiry:    &expiry,
	}
	if err := saveTestResult("svc", "acct", res); err != nil {
		t.Fatalf("saveTestResult: %v", err)
	}
	got := TestResultFor("svc", "acct")
	if got == nil {
		t.Fatal("verdict not persisted")
	}
	if got.Verdict != verdictInvalid || got.ReasonClass != reasonAuthRejected ||
		got.Provider != "github" || got.RetryAfterMS != 2500 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if got.KeyExpiry == nil || !got.KeyExpiry.Equal(expiry) {
		t.Fatalf("key_expiry mismatch: %v want %v", got.KeyExpiry, expiry)
	}
	if got.TestedAt.IsZero() {
		t.Fatal("tested_at lost")
	}
	if TestResultFor("svc", "none") != nil {
		t.Fatal("phantom verdict for untested item")
	}
}

// updateTestResults mutates under a flock'd load-modify-save — concurrent
// writers on different keys must merge, and the file itself must stay
// parseable (no torn write).
func TestUpdateTestResultsConcurrentWriters(t *testing.T) {
	_, testsP := stubSidecars(t)
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := updateTestResults(func(m map[string]TestResult) {
				m[statKey("svc", fmt.Sprintf("acct-%d", i))] = TestResult{
					Verdict:  verdictValid,
					TestedAt: time.Now().UTC(),
				}
			}); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	results, err := loadTestResults()
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != n {
		t.Fatalf("lost update: want %d verdicts, got %d", n, len(results))
	}
	raw, err := os.ReadFile(testsP)
	if err != nil {
		t.Fatal(err)
	}
	var probe map[string]TestResult
	if err := json.Unmarshal(raw, &probe); err != nil || len(probe) != n {
		t.Fatalf("torn tests.json: err=%v entries=%d", err, len(probe))
	}
}

// Same discipline on labels.json — both sidecars share updateSidecar.
func TestUpdateLabelsConcurrentWriters(t *testing.T) {
	stubSidecars(t)
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := updateLabels(func(m map[string]ItemLabels) {
				m[statKey("svc", fmt.Sprintf("acct-%d", i))] = ItemLabels{Type: "api-key", Provider: "groq"}
			}); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	labels, err := loadLabels()
	if err != nil || len(labels) != n {
		t.Fatalf("lost update: want %d labels, got %d (err %v)", n, len(labels), err)
	}
}

// A corrupt sidecar reads as empty — a bad file must not break listing or
// later writes. Readers (repair=false) leave the file untouched so a
// concurrent writer holding the flock is never raced; the repair move to
// .bak runs only inside updateSidecar under the writer flock.
func TestCorruptSidecarMovedAside(t *testing.T) {
	labelsP, testsP := stubSidecars(t)
	if err := os.WriteFile(labelsP, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(testsP, []byte("[1,2,"), 0o600); err != nil {
		t.Fatal(err)
	}
	labels, err := loadLabels()
	if err != nil || len(labels) != 0 {
		t.Fatalf("corrupt labels.json: labels=%v err=%v", labels, err)
	}
	if _, err := os.Stat(labelsP + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reader must not repair: .bak stat err=%v", err)
	}
	results, err := loadTestResults()
	if err != nil || len(results) != 0 {
		t.Fatalf("corrupt tests.json: results=%v err=%v", results, err)
	}
	if _, err := os.Stat(testsP + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reader must not repair: .bak stat err=%v", err)
	}
	// The writer path repairs under the flock: first write moves the
	// corrupt file aside and stores fresh data.
	if err := updateLabels(func(m map[string]ItemLabels) {
		m[statKey("svc", "acct")] = ItemLabels{Type: "api-key"}
	}); err != nil {
		t.Fatalf("writer repair: %v", err)
	}
	if _, err := os.Stat(labelsP + ".bak"); err != nil {
		t.Fatalf("writer did not move corrupt labels.json to .bak: %v", err)
	}
	if err := updateTestResults(func(m map[string]TestResult) {
		m[statKey("svc", "acct")] = TestResult{Verdict: verdictValid}
	}); err != nil {
		t.Fatalf("writer repair: %v", err)
	}
	if _, err := os.Stat(testsP + ".bak"); err != nil {
		t.Fatalf("writer did not move corrupt tests.json to .bak: %v", err)
	}
	// List still works through enrichment for unlabeled items — no fields,
	// no error.
	items := EnrichItemsWithLabels([]Item{{Service: "other", Account: "acct"}})
	items = EnrichItemsWithTestResults(items)
	if items[0].Type != "" || items[0].LastTestVerdict != "" {
		t.Fatalf("corrupt sidecar leaked fields: %+v", items[0])
	}
	// Writes recover: a fresh sidecar replaces the moved-aside file.
	if err := saveTestResult("svc", "acct", TestResult{Verdict: verdictValid, TestedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("write after corruption: %v", err)
	}
	if got := TestResultFor("svc", "acct"); got == nil || got.Verdict != verdictValid {
		t.Fatalf("verdict not readable after recovery: %+v", got)
	}
}

// Sidecar reads work on a replica-style config — labels and verdicts are
// local metadata and stay readable where the store itself is read-only
// (KTD1). Write refusal on replica is exercised in U3.
func TestSidecarReadsOnReplicaConfig(t *testing.T) {
	stubSidecars(t)
	t.Setenv("OMASEAL_REPLICA", "1")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	old := currentStore
	t.Cleanup(func() { currentStore = old })
	if err := selectStore(); err != nil {
		t.Fatalf("selectStore: %v", err)
	}
	if err := updateLabels(func(m map[string]ItemLabels) {
		m[statKey("svc", "acct")] = ItemLabels{Type: "api-key", Provider: "openrouter"}
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveTestResult("svc", "acct", TestResult{Verdict: verdictValid, TestedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if l := LabelFor("svc", "acct"); l == nil || l.Provider != "openrouter" {
		t.Fatalf("labels unreadable on replica config: %+v", l)
	}
	if r := TestResultFor("svc", "acct"); r == nil || r.Verdict != verdictValid {
		t.Fatalf("verdict unreadable on replica config: %+v", r)
	}
}
