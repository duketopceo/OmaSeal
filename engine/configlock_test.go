package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// whileStoreLocked runs fn while this test holds store.lock, checks that fn
// waits for it, applies change to the saved config and lets fn finish.
func whileStoreLocked(t *testing.T, storeDir string, change func(*omasealConfig), fn func() error) {
	t.Helper()
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(storeDir, nativeLockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := lockFile(lock, lockExclusive); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		t.Fatalf("did not wait for store.lock: %v", err)
	case <-time.After(2 * time.Second):
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	change(&cfg)
	if err := saveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := unlockFile(lock); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSyncRecipientsConfigLocksLoadAndSave(t *testing.T) {
	e := newTailscaleTestEnv(t)
	ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
	want := []namedRecipient{{Name: "other", Pubkey: testRecipientPub(t)}}
	if err := os.MkdirAll(ns.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Committed by another process after this one loaded its list.
	if err := ns.writeCommitted(want); err != nil {
		t.Fatal(err)
	}
	whileStoreLocked(t, ns.dir,
		func(c *omasealConfig) { c.Replica = true },
		func() error { return syncRecipientsConfig(ns) })
	cfg, err := loadConfig()
	if err != nil || !cfg.Replica || recipientSetHash(cfg.Recipients) != recipientSetHash(want) {
		t.Fatalf("config = %+v %v", cfg, err)
	}
}

func TestReplicaEnableKeepsChangesMadeDuringPrompt(t *testing.T) {
	added := []namedRecipient{{Name: "added", Pubkey: testRecipientPub(t)}}
	for _, becomesPrimary := range []bool{false, true} {
		_, rt, _ := replicaWithItems(t)
		changed := false
		rt.IsTTY = func() bool {
			if !changed {
				changed = true
				cfg, err := loadConfig()
				if err != nil {
					t.Fatal(err)
				}
				cfg.Recipients = added
				if becomesPrimary {
					cfg.TailscaleSync = &tailscaleSyncConfig{Role: "primary"}
				}
				if err := saveConfig(cfg); err != nil {
					t.Fatal(err)
				}
			}
			return true
		}
		err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica", "--replace-existing-store"}, io.Discard)
		cfg, loadErr := loadConfig()
		if loadErr != nil || recipientSetHash(cfg.Recipients) != recipientSetHash(added) {
			t.Fatalf("recipient change lost: %+v %v", cfg, loadErr)
		}
		if becomesPrimary {
			if err == nil || !strings.Contains(err.Error(), "primary is still configured") || cfg.Replica {
				t.Fatalf("role check not repeated: %v %+v", err, cfg)
			}
		} else if err != nil || !cfg.Replica {
			t.Fatalf("enable: %v %+v", err, cfg)
		}
	}
}

func TestPrimaryEnableAndDisableSaveUnderStoreLock(t *testing.T) {
	h := newPrimaryHarness(t)
	h.sshDocs["alpha"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	extra := namedRecipient{Name: "added", Pubkey: testRecipientPub(t)}
	add := func(c *omasealConfig) { c.Recipients = append(c.Recipients, extra) }
	has := func() bool {
		cfg, err := loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range cfg.Recipients {
			if r == extra {
				return true
			}
		}
		return false
	}
	rerun := func() error {
		_, err := h.enable("--role", "primary", "--hosts", "alpha")
		return err
	}
	// The first run registers the host, which takes the lock by itself.
	if err := rerun(); err != nil {
		t.Fatal(err)
	}
	whileStoreLocked(t, h.env.paths.storeDir, add, rerun)
	if !has() {
		t.Fatal("enable dropped a recipient saved while it waited")
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Recipients = nil
	if err := saveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	whileStoreLocked(t, h.env.paths.storeDir, add, func() error {
		return disableTailscaleSyncWithRuntime(h.rt, nil, &out)
	})
	if !has() || !strings.Contains(out.String(), "added") {
		t.Fatalf("disable dropped a recipient saved while it waited:\n%s", out.String())
	}
}
