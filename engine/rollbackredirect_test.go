package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRollbackRefusesRedirectedDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink setup requires Unix semantics")
	}
	for _, linkedFirst := range []bool{false, true} {
		home := t.TempDir()
		t.Setenv("HOME", home)
		anchor := filepath.Join(home, ".hermes")
		t.Setenv("HERMES_HOME", anchor)
		target := anchor
		if linkedFirst {
			target = t.TempDir()
			if err := os.Symlink(target, anchor); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Mkdir(anchor, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(anchor, "file")
		snap, err := snapshotManagedFile(path)
		if err != nil {
			t.Fatal(err)
		}
		snap.Installed = []byte("new\n")
		if err := os.WriteFile(path, snap.Installed, 0o600); err != nil {
			t.Fatal(err)
		}
		if linkedFirst {
			if err := restoreManagedFileSnapshot(snap); err != nil {
				t.Fatalf("home linked before the snapshot: %v", err)
			}
			continue
		}
		other := t.TempDir()
		if err := os.WriteFile(filepath.Join(other, "file"), snap.Installed, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(anchor, anchor+".was"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, anchor); err != nil {
			t.Fatal(err)
		}
		if err := restoreManagedFileSnapshot(snap); err == nil || !strings.Contains(err.Error(), "left in place") {
			t.Fatalf("restore through a redirected home: %v", err)
		}
		if _, err := os.Stat(filepath.Join(other, "file")); err != nil {
			t.Fatalf("rollback reached the other tree: %v", err)
		}
	}
}
