package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWorkdaySettings(t *testing.T) {
	for _, tc := range []struct {
		name, input    string
		capHours       int
		minutes        int
		idle           bool
		route, preview string
	}{
		{"workday", "4\ns\ny\n", 0, 960, false, "", ""},
		{"lower cap", "4\ns\ny\n", 8, 30, true, "", ""},
		{"custom", "c\n45 idle\ns\ny\n", 8, 45, true, "", ""},
		{"custom over cap", "c\n481\ns\ny\n", 8, 30, true, "", ""},
		{"invalid input", "c\n0\nc\nabc\ns\n", 8, 30, true, "", ""},
		{"discard", "3\nq\n", 0, 30, true, "", ""},
		{"default no", "2\ns\n\n", 0, 30, true, "", ""},
		{"desktop", "2\nd\ny\ns\ny\n", 4, 240, false, "desktop", "desktop"},
		{"manual", "m\ns\ny\n", 0, 30, true, "manual", ""},
		{"herdr", "h\ny\ny\ns\ny\n", 0, 30, true, "herdr", "herdr"},
		{"unpaired", "h\nn\ns\n", 0, 30, true, "", ""},
		{"missing notice", "h\ny\nn\ns\n", 0, 30, true, "", "herdr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupAgentEnv(t)
			before := AgentPolicy{Mode: "ask", SessionMinutes: 30, KeepAlive: true, MaxUnlockHours: tc.capHours,
				PrimaryAgent: "claude", Agents: []string{"claude"}, AllowUngated: true}
			if err := saveAgentPolicy(before); err != nil {
				t.Fatal(err)
			}
			old := macosPresenceFunc
			t.Cleanup(func() { macosPresenceFunc = old })
			checks := 0
			macosPresenceFunc = func(context.Context, string) error {
				checks++
				return nil
			}
			var out bytes.Buffer
			var preview string
			err := editWorkday(bufio.NewReader(strings.NewReader(tc.input)), &out, true, func(p AgentPolicy) error {
				preview = p.PromptRoute
				if p.SessionMinutes != tc.minutes {
					t.Fatalf("wrong preview duration: %d", p.SessionMinutes)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			want := before
			want.SessionMinutes, want.KeepAlive, want.PromptRoute = tc.minutes, tc.idle, tc.route
			got, err := loadAgentPolicy()
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v (%v), want %+v", got, err, want)
			}
			wantChecks := 0
			if !reflect.DeepEqual(before, want) {
				wantChecks = 1
			}
			if checks != wantChecks || preview != tc.preview {
				t.Fatalf("presence checks=%d preview=%q", checks, preview)
			}
			if _, ok := readSessionExpiry(); ok {
				t.Fatal("settings minted a session")
			}
		})
	}
}

func TestWorkdayStrictPresence(t *testing.T) {
	setupAgentEnv(t)
	before := AgentPolicy{Mode: "lock", SessionMinutes: 30, AllowUngated: true}
	if err := saveAgentPolicy(before); err != nil {
		t.Fatal(err)
	}
	old := macosPresenceFunc
	t.Cleanup(func() { macosPresenceFunc = old })
	macosPresenceFunc = func(context.Context, string) error { return errMacPresenceUnavailable }
	stubPresence(t, false, nil, errNoPresenceMechanism)
	var out bytes.Buffer
	err := editWorkday(bufio.NewReader(strings.NewReader("4\ns\ny\n")), &out, false, nil)
	if !errors.Is(err, errNoPresenceMechanism) {
		t.Fatalf("missing strict gate: %v", err)
	}
	got, err := loadAgentPolicy()
	if err != nil || !reflect.DeepEqual(got, before) {
		t.Fatalf("changed policy: %+v (%v)", got, err)
	}
}

func TestWorkdayConcurrentLock(t *testing.T) {
	setupAgentEnv(t)
	old := macosPresenceFunc
	t.Cleanup(func() { macosPresenceFunc = old })
	macosPresenceFunc = func(context.Context, string) error {
		return saveAgentPolicy(AgentPolicy{Mode: "lock", SessionMinutes: 15})
	}
	var out bytes.Buffer
	err := editWorkday(bufio.NewReader(strings.NewReader("4\ns\ny\n")), &out, false, nil)
	if err == nil || AgentMode() != "lock" {
		t.Fatalf("concurrent change lost: %v", err)
	}
}

func TestWorkdayLocalDeadline(t *testing.T) {
	old := agentNow
	t.Cleanup(func() { agentNow = old })
	agentNow = func() time.Time { return time.Date(2026, 12, 30, 16, 0, 0, 0, time.Local) }
	var out bytes.Buffer
	showWorkday(&out, AgentPolicy{Mode: "ask", SessionMinutes: 960}, true)
	if !strings.Contains(out.String(), "Thu Dec 31 · 08:00") {
		t.Fatal(out.String())
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if len([]rune(line)) > 40 {
			t.Errorf("too wide: %q", line)
		}
	}
}
