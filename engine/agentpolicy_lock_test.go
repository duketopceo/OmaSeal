package main

import (
	"context"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestAgentPolicyWritersSerialize(t *testing.T) {
	before := AgentPolicy{Mode: "open", SessionMinutes: 30}
	draft := before
	draft.SessionMinutes = 960
	for _, tc := range []struct {
		name  string
		write func() error
	}{
		{"mode", func() error { return SetAgentMode("ask", 0, false) }},
		{"stale open", func() error { return changeAgentMode(context.Background(), "open", 0, false) }},
		{"demotion", demoteOpenPolicy},
		{"keepalive", func() error { return SetKeepAlive(true) }},
		{"primary", func() error { return SetPrimaryAgent("claude") }},
		{"defaults", func() error { return SetDefaultAgents([]string{"claude"}) }},
		{"settings", func() error { return saveWorkday(before, draft) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "settings" && runtime.GOOS == "windows" {
				t.Skip("Windows settings use the native passphrase prompt")
			}
			setupAgentEnv(t)
			if err := saveAgentPolicy(before); err != nil {
				t.Fatal(err)
			}
			oldPresence, oldHook := macosPresenceFunc, unlockGateContended
			t.Cleanup(func() { macosPresenceFunc, unlockGateContended = oldPresence, oldHook })
			macosPresenceFunc = func(context.Context, string) error { return nil }
			contended := make(chan struct{})
			unlockGateContended = func() { close(contended) }
			release, err := acquireFileGate(context.Background(), agentPolicyPath()+".lock", nil)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- tc.write() }()
			select {
			case err := <-done:
				release()
				t.Fatalf("write bypassed policy lock: %v", err)
			case <-contended:
			case <-time.After(3 * time.Second):
				release()
				<-done
				t.Fatal("writer never reached policy lock")
			}
			// The holder finishes a demotion before the waiting writer can load.
			changed := AgentPolicy{Mode: "ask", SessionMinutes: 45, PromptRoute: "desktop"}
			err = saveAgentPolicy(changed)
			release()
			writeErr := <-done
			if err != nil {
				t.Fatal(err)
			}
			wantConflict := tc.name == "settings" || tc.name == "stale open"
			if (writeErr != nil) != wantConflict {
				t.Fatalf("unexpected save result: %v", writeErr)
			}
			got, err := loadAgentPolicy()
			if err != nil || got.Mode != "ask" || got.SessionMinutes != 45 || got.PromptRoute != "desktop" {
				t.Fatalf("lost concurrent update: %+v (%v)", got, err)
			}
		})
	}
}

func TestAgentPolicyDemotionPreservesFields(t *testing.T) {
	setupAgentEnv(t)
	p := AgentPolicy{Mode: "open", AllowUngated: true, SessionMinutes: 90, KeepAlive: true, MaxUnlockHours: 8,
		PromptRoute: "desktop", PrimaryAgent: "claude", Agents: []string{"claude"}}
	for _, mode := range []string{"open", "ask", "lock"} {
		p.Mode = mode
		if err := saveAgentPolicy(p); err != nil {
			t.Fatal(err)
		}
		if err := demoteOpenPolicy(); err != nil {
			t.Fatal(err)
		}
		want := p
		if mode == "open" {
			want.Mode, want.AllowUngated = "ask", false
		}
		got, err := loadAgentPolicy()
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v: %v", got, want, err)
		}
	}
}

func TestAgentPolicyModeConfirmationRejectsConcurrentLock(t *testing.T) {
	setupAgentEnv(t)
	old := macosPresenceFunc
	t.Cleanup(func() { macosPresenceFunc = old })
	macosPresenceFunc = func(context.Context, string) error {
		// The dialog must not hold the lock, and approval applies only to
		// the ask policy that was seen before this intervening change.
		if err := SetAgentMode("lock", 0, false); err != nil {
			t.Fatalf("policy lock held during confirmation: %v", err)
		}
		return nil
	}
	if err := changeAgentMode(context.Background(), "open", 0, false); err == nil || AgentMode() != "lock" {
		t.Fatalf("stale mode change accepted: mode=%s err=%v", AgentMode(), err)
	}
}
