package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
)

// featureOwnedState records which files OmaSeal wrote for an optional feature.
// Disable only removes files whose bytes still match the recorded hashes, so a
// user edit or a pre-existing file is never treated as ours.
type featureOwnedState struct {
	Files         map[string]string `json:"files,omitempty"`
	ReplicaBefore *bool             `json:"replica_before,omitempty"`
	// Dirs records where each file's directory resolved at install time, so a
	// later symlink swap at or above a managed base cannot redirect overwrite
	// or removal to files OmaSeal did not install.
	Dirs map[string]string `json:"dirs,omitempty"`
}

func (st *featureOwnedState) recordFile(path, hash string) error {
	if err := st.recordDir(path); err != nil {
		return err
	}
	st.Files[path] = hash
	return nil
}

// recordDir remembers where path's directory resolves, without claiming the
// file itself.
func (st *featureOwnedState) recordDir(path string) error {
	dir, err := resolveDir(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("resolve directory of %s: %w", path, err)
	}
	if st.Dirs == nil {
		st.Dirs = map[string]string{}
	}
	st.Dirs[path] = dir
	return nil
}

// resolveDir resolves symlinks in dir, including in the existing ancestors of a
// directory that has not been created (or was removed).
func resolveDir(dir string) (string, error) {
	real, err := filepath.EvalSymlinks(dir)
	if !errors.Is(err, os.ErrNotExist) {
		return real, err
	}
	if _, lerr := os.Lstat(dir); lerr == nil {
		return "", fmt.Errorf("%s is a dangling symlink", dir)
	}
	parent := filepath.Dir(dir)
	if parent == dir {
		return "", err
	}
	real, err = resolveDir(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(real, filepath.Base(dir)), nil
}

// checkNotRelocated fails when any owned file's directory moved since install.
func (st featureOwnedState) checkNotRelocated() error {
	for _, path := range ownedPaths(st) {
		moved, err := st.relocated(path)
		if err != nil {
			return err
		}
		if moved {
			return fmt.Errorf("%s now resolves to a different directory than at install", path)
		}
	}
	return nil
}

// relocated reports whether an owned path now resolves to a different
// directory than the one OmaSeal installed into.
func (st featureOwnedState) relocated(path string) (bool, error) {
	want, ok := st.Dirs[path]
	if !ok {
		return false, nil
	}
	got, err := resolveDir(filepath.Dir(path))
	if err != nil {
		return false, err
	}
	return got != want, nil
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
	if err := rejectManagedSymlink(path); err != nil {
		return st, err
	}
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

// featureOperationLock serializes read-modify-write feature operations across
// processes. It is acquired before the first role/config guard so two commands
// cannot both decide a role is unset and then persist conflicting state.
type featureOperationLock struct {
	file *os.File
}

func acquireFeatureOperationLock(name string) (*featureOperationLock, error) {
	dir := featureStateDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name+".lock")
	if err := rejectManagedSymlink(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := rejectManagedSymlink(path); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := lockFile(f, lockExclusive); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("locking %s: %w", path, err)
	}
	return &featureOperationLock{file: f}, nil
}

func (l *featureOperationLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	unlockErr := unlockFile(l.file)
	closeErr := l.file.Close()
	l.file = nil
	return errors.Join(unlockErr, closeErr)
}

func closeFeatureOperationLock(lock *featureOperationLock, retErr *error) {
	if err := lock.Close(); err != nil {
		if *retErr == nil {
			*retErr = fmt.Errorf("release feature operation lock: %w", err)
		} else {
			*retErr = errors.Join(*retErr, fmt.Errorf("release feature operation lock: %w", err))
		}
	}
}

func saveFeatureState(name string, st featureOwnedState) error {
	if st.Files == nil {
		st.Files = map[string]string{}
	}
	path := featureStatePath(name)
	if err := rejectManagedSymlink(path); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := rejectManagedSymlink(path); err != nil {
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
	path := featureStatePath(name)
	if err := rejectManagedSymlink(path); err != nil {
		return err
	}
	err := os.Remove(path)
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
	if err := rejectManagedSymlink(path); err != nil {
		return err
	}
	hash := bytesSHA256(data)
	if recorded, owned := st.Files[path]; owned {
		moved, err := st.relocated(path)
		if err != nil {
			return err
		}
		if moved {
			return fmt.Errorf("%s now resolves to a different directory than at install; refusing to overwrite it", path)
		}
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
	if err := rejectManagedSymlink(path); err != nil {
		return err
	}
	if err := writeFileMode(path, data, mode); err != nil {
		return err
	}
	return st.recordFile(path, hash)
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
		link, linkErr := managedPathSymlink(p)
		if linkErr != nil {
			errs = append(errs, linkErr)
			left = append(left, p)
			continue
		}
		if link != "" {
			left = append(left, p)
			continue
		}
		moved, err := st.relocated(p)
		if err != nil {
			errs = append(errs, err)
			left = append(left, p)
			continue
		}
		if moved {
			left = append(left, p)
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

// managedPathAnchor returns the user-owned base whose descendants must not be
// symlinked. The base itself may be a symlink (a dotfiles-managed home, for
// example), so only components below it are checked.
func managedPathAnchor(path string) string {
	clean := filepath.Clean(path)
	home, _ := os.UserHomeDir()
	candidates := []string{}
	add := func(v string) {
		if strings.TrimSpace(v) != "" {
			candidates = append(candidates, filepath.Clean(v))
		}
	}
	add(home)
	if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
		add(v)
	} else if home != "" {
		add(filepath.Join(home, ".config"))
	}
	if v := os.Getenv("XDG_STATE_HOME"); v != "" {
		add(v)
	} else if home != "" {
		add(filepath.Join(home, ".local", "state"))
	}
	if v := os.Getenv("HERMES_HOME"); v != "" {
		add(v)
	} else if home != "" {
		add(filepath.Join(home, ".hermes"))
	}
	best := ""
	for _, c := range candidates {
		rel, err := filepath.Rel(c, clean)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			continue
		}
		if len(c) > len(best) {
			best = c
		}
	}
	if best != "" {
		return best
	}
	return filepath.Dir(clean)
}

// firstSymlinkBelow walks path components below root without following links.
// It returns the first symlink component, or "" when none exists yet.
func firstSymlinkBelow(root, target string) (string, error) {
	root = filepath.Clean(root)
	target = filepath.Clean(target)
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return "", nil
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		root = filepath.Dir(target)
		rel = filepath.Base(target)
	}
	cur := root
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return cur, nil
		}
	}
	return "", nil
}

// managedPathSymlink reports the first symlink component in a managed path.
func managedPathSymlink(path string) (string, error) {
	return firstSymlinkBelow(managedPathAnchor(path), path)
}

func rejectManagedSymlink(path string) error {
	link, err := managedPathSymlink(path)
	if err != nil {
		return err
	}
	if link != "" {
		return fmt.Errorf("managed path %s traverses symlink %s; refusing to write or delete through it", path, link)
	}
	return nil
}

// managedFileSnapshot captures one file before a multi-file update so a later
// failure can restore the exact previous bytes and mode.
type managedFileSnapshot struct {
	Path    string
	Existed bool
	Data    []byte
	Mode    os.FileMode
	// Installed is what the update writes. Rollback only replaces a file that
	// still holds exactly these bytes.
	Installed []byte
	// Dir is where the file's directory resolved when the snapshot was taken.
	// Rollback refuses once it resolves elsewhere, such as a redirected home.
	Dir string
}

func snapshotManagedFile(path string) (managedFileSnapshot, error) {
	if err := rejectManagedSymlink(path); err != nil {
		return managedFileSnapshot{}, err
	}
	dir, err := resolveDir(filepath.Dir(path))
	if err != nil {
		return managedFileSnapshot{}, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return managedFileSnapshot{Path: path, Dir: dir}, nil
	}
	if err != nil {
		return managedFileSnapshot{}, err
	}
	if !info.Mode().IsRegular() {
		return managedFileSnapshot{}, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return managedFileSnapshot{}, err
	}
	return managedFileSnapshot{Path: path, Existed: true, Data: data, Mode: info.Mode().Perm(), Dir: dir}, nil
}

func restoreManagedFileSnapshot(snap managedFileSnapshot) error {
	if err := rejectManagedSymlink(snap.Path); err != nil {
		return err
	}
	if snap.Dir != "" {
		dir, err := resolveDir(filepath.Dir(snap.Path))
		if err != nil {
			return err
		}
		if dir != snap.Dir {
			return fmt.Errorf("its directory now resolves to %s instead of %s; left in place", dir, snap.Dir)
		}
	}
	current, err := os.ReadFile(snap.Path)
	if errors.Is(err, os.ErrNotExist) && !snap.Existed {
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(current, snap.Installed) {
		return errors.New("changed after OmaSeal wrote it; left in place")
	}
	if snap.Existed {
		return writeFileMode(snap.Path, snap.Data, snap.Mode)
	}
	err = os.Remove(snap.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func restoreManagedFileSnapshots(snaps []managedFileSnapshot) error {
	var errs []error
	for i := len(snaps) - 1; i >= 0; i-- {
		if err := restoreManagedFileSnapshot(snaps[i]); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", snaps[i].Path, err))
		}
	}
	return errors.Join(errs...)
}

// writeBackupCopy saves data beside path under a new timestamped name with
// the given mode, never replacing an existing file, and reads it back before
// returning the backup's path.
func writeBackupCopy(path, label string, data []byte, mode os.FileMode) (string, error) {
	base := path + "." + label + "-" + time.Now().UTC().Format("20060102T150405Z")
	name := base
	var f *os.File
	for i := 2; ; i++ {
		var err error
		f, err = os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || i > 100 {
			return "", fmt.Errorf("create backup: %w", err)
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
	_, err := f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		var got []byte
		if got, err = os.ReadFile(name); err == nil && !bytes.Equal(got, data) {
			err = errors.New("backup does not match the original")
		}
	}
	if err != nil {
		_ = os.Remove(name)
		return "", fmt.Errorf("write backup %s: %w", name, err)
	}
	return name, nil
}

// printableOnly drops control characters, so text from another machine
// cannot drive this terminal.
func printableOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

func ownedPaths(st featureOwnedState) []string {
	out := make([]string, 0, len(st.Files))
	for p := range st.Files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
