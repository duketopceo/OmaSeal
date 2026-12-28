package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// featureOwnedState records which files OmaSeal wrote for an optional feature.
// Disable only removes files whose bytes still match the recorded hashes, so a
// user edit or a pre-existing file is never treated as ours.
type featureOwnedState struct {
	Files         map[string]string `json:"files,omitempty"`
	ReplicaBefore *bool             `json:"replica_before,omitempty"`
}

func featureStateDir() string {
	return filepath.Join(svcXDGDir("XDG_STATE_HOME", ".local", "state"), "omaseal", "features")
}

func featureStatePath(name string) string {
	return filepath.Join(featureStateDir(), name+".json")
}

func loadFeatureState(name string) (featureOwnedState, error) {
	st := featureOwnedState{Files: map[string]string{}}
	path := featureStatePath(name)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("parse %s: %w", path, err)
	}
	if st.Files == nil {
		st.Files = map[string]string{}
	}
	return st, nil
}

func saveFeatureState(name string, st featureOwnedState) error {
	if st.Files == nil {
		st.Files = map[string]string{}
	}
	path := featureStatePath(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileMode(path, data, 0o600)
}

func removeFeatureState(name string) error {
	err := os.Remove(featureStatePath(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func bytesSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// validateManagedTarget checks ownership before a multi-step operation makes
// other changes. Preflighting this lets callers fail before mutating stores or
// registering recipients.
func validateManagedTarget(st featureOwnedState, path string, data []byte, allowAdopt bool) error {
	hash := bytesSHA256(data)
	if recorded, owned := st.Files[path]; owned {
		existing, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if bytesSHA256(existing) != recorded {
			return fmt.Errorf("%s was modified after OmaSeal installed it; refusing to overwrite it", path)
		}
		return nil
	}
	existing, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !allowAdopt || bytesSHA256(existing) != hash {
		return fmt.Errorf("%s already exists and is not managed by OmaSeal; move it aside or keep using the manual setup", path)
	}
	return nil
}

// writeManagedFile installs data and records its hash. An existing file is
// replaceable only when the state file already owns it (or when allowAdopt is
// true and the bytes are identical, e.g. a script copied from the repo).
func writeManagedFile(st *featureOwnedState, path string, data []byte, mode os.FileMode, allowAdopt bool) error {
	if err := validateManagedTarget(*st, path, data, allowAdopt); err != nil {
		return err
	}
	hash := bytesSHA256(data)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := writeFileMode(path, data, mode); err != nil {
		return err
	}
	st.Files[path] = hash
	return nil
}

// removeManagedFiles removes only files whose current hash still matches the
// installed hash. It returns paths left behind because they changed or because
// removal failed.
func removeManagedFiles(st *featureOwnedState, paths []string) (left []string, errs []error) {
	seen := map[string]bool{}
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		hash, ok := st.Files[p]
		if !ok {
			continue
		}
		data, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			delete(st.Files, p)
			continue
		}
		if err != nil {
			errs = append(errs, err)
			left = append(left, p)
			continue
		}
		if bytesSHA256(data) != hash {
			left = append(left, p)
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
			left = append(left, p)
			continue
		}
		delete(st.Files, p)
	}
	return left, errs
}

func ownedPaths(st featureOwnedState) []string {
	out := make([]string, 0, len(st.Files))
	for p := range st.Files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
