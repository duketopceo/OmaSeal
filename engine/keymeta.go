package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Item metadata sidecars: labels.json and tests.json live beside flags.json
// in the state dir, keyed by statKey(service, account). They deliberately
// sit outside items.json — that file is daemon-owned and saved under d.mu
// with no flock, so CLI writes would race it; sidecars use the proven
// updateFlags flock'd load-modify-save discipline and work with the daemon
// running or not.
//
// Corruption policy: an unparseable sidecar is moved aside to <name>.bak
// and treated as empty — a bad file must not break listing or writes.

// ItemLabels is one labels.json record: the item type plus provider
// identity and provider-specific auxiliary attrs (cf_email, cf_auth).
type ItemLabels struct {
	Type     string            `json:"type,omitempty"`
	Provider string            `json:"provider,omitempty"`
	Attrs    map[string]string `json:"attrs,omitempty"`
}

// Attr returns one auxiliary label attribute, or "".
func (l *ItemLabels) Attr(name string) string {
	if l == nil {
		return ""
	}
	return l.Attrs[name]
}

// setProvider writes the provider label and defaults the type to api-key
// when unset — a provider is only meaningful for testable keys. Shared by
// every label write path (label, set --provider, --suggest --apply).
func (l *ItemLabels) setProvider(p string) {
	l.Provider = p
	if l.Type == "" {
		l.Type = "api-key"
	}
}

// sidecarPath resolves a metadata sidecar beside flags.json.
func sidecarPath(name string) (string, error) {
	dir, err := ensureLogDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

// Sidecar file seams for tests.
var (
	labelsFile = func() (string, error) { return sidecarPath("labels.json") }
	testsFile  = func() (string, error) { return sidecarPath("tests.json") }
)

// loadSidecar reads a JSON-map sidecar. Corrupt input yields the empty map:
// the documented policy is "treat corrupt as empty". Repair (the .bak move)
// runs only under repair=true — callers holding the writer flock — so a
// reader can never move aside a file a concurrent writer just repaired.
func loadSidecar[T any](path string, out *map[string]T, repair bool) error {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		// Unmarshal can populate the map before failing — discard the
		// partial decode so callers see the documented empty map.
		*out = map[string]T{}
		if !repair {
			WriteLog("sidecar: corrupt %s ignored (reader)", filepath.Base(path))
			return nil
		}
		bak := path + ".bak"
		if rerr := os.Rename(path, bak); rerr != nil {
			return fmt.Errorf("sidecar %s corrupt and .bak move failed: %w", path, rerr)
		}
		WriteLog("sidecar: corrupt %s moved aside to .bak", filepath.Base(path))
	}
	// Literal `null` decodes to a nil map without error — normalize so
	// writer mutators never insert into nil.
	if *out == nil {
		*out = map[string]T{}
	}
	return nil
}

// saveSidecar writes the map atomically: temp file + rename, mode 0600.
func saveSidecar[T any](path string, m map[string]T) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// updateSidecar serializes a load-modify-save cycle behind a flock on
// <path>.lock — same pattern as updateFlags, so concurrent writers merge
// instead of clobbering each other's full-map replacement.
func updateSidecar[T any](filePath func() (string, error), mut func(map[string]T)) error {
	path, err := filePath()
	if err != nil {
		return err
	}
	lf, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("locking sidecar %s: %w", filepath.Base(path), err)
	}
	defer func() { _ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN) }()
	m := map[string]T{}
	if err := loadSidecar(path, &m, true); err != nil {
		return err
	}
	mut(m)
	if len(m) == 0 {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil // don't create an empty sidecar file
		}
	}
	return saveSidecar(path, m)
}

// loadLabels returns every item's labels keyed by statKey.
func loadLabels() (map[string]ItemLabels, error) {
	path, err := labelsFile()
	if err != nil {
		return nil, err
	}
	m := map[string]ItemLabels{}
	if err := loadSidecar(path, &m, false); err != nil {
		return nil, err
	}
	return m, nil
}

// updateLabels runs a flock'd load-modify-save on labels.json.
func updateLabels(mut func(map[string]ItemLabels)) error {
	return updateSidecar(labelsFile, mut)
}

// LabelFor returns the label record for one item, or nil.
func LabelFor(service, account string) *ItemLabels {
	labels, err := loadLabels()
	if err != nil {
		return nil
	}
	if l, ok := labels[statKey(service, account)]; ok {
		label := l
		return &label
	}
	return nil
}

// loadTestResults returns every persisted test verdict keyed by statKey.
func loadTestResults() (map[string]TestResult, error) {
	path, err := testsFile()
	if err != nil {
		return nil, err
	}
	m := map[string]TestResult{}
	if err := loadSidecar(path, &m, false); err != nil {
		return nil, err
	}
	return m, nil
}

// updateTestResults runs a flock'd load-modify-save on tests.json.
func updateTestResults(mut func(map[string]TestResult)) error {
	return updateSidecar(testsFile, mut)
}

// saveTestResult persists one item's verdict under its statKey.
func saveTestResult(service, account string, r TestResult) error {
	return updateTestResults(func(m map[string]TestResult) {
		m[statKey(service, account)] = r
	})
}

// clearTestResult drops one item's tests.json entry — a new value or a
// changed provider label makes any cached verdict stale.
func clearTestResult(service, account string) error {
	return updateTestResults(func(m map[string]TestResult) {
		delete(m, statKey(service, account))
	})
}

// TestResultFor returns the persisted verdict for one item, or nil.
func TestResultFor(service, account string) *TestResult {
	results, err := loadTestResults()
	if err != nil {
		return nil
	}
	if r, ok := results[statKey(service, account)]; ok {
		res := r
		return &res
	}
	return nil
}
