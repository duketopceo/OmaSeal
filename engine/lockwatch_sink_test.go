package main

import (
	"testing"
	"time"
)

func TestLockAllSessionsWipesAndDemotes(t *testing.T) {
	setupAgentEnv(t)
	// Seed an open-mode policy + a live session file.
	if err := SetAgentMode("open", 60, false); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	if err := writeSessionExpiry(time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	if err := lockAllSessions(); err != nil {
		t.Fatalf("lockAllSessions: %v", err)
	}
	p, err := loadAgentPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != "ask" {
		t.Fatalf("open mode must demote to ask after a lock event, got %q", p.Mode)
	}
	if _, ok := readSessionExpiry(); ok {
		t.Fatal("agent session expiry must be wiped")
	}
}
