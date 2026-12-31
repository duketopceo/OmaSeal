package main

import (
	"strings"
	"testing"
	"time"

	"charm.land/lipgloss/v2"
)

func TestDoctorPanel(t *testing.T) {
	checks := []checkResult{
		{name: "backend", ok: true, message: "native · encrypted"},
		{name: "agent-fit", ok: true, message: "detected: claude\n  - help text"},
		{name: "bitwarden (bw)", optional: true, message: "not installed\ninstall instructions"},
		{name: "future-check", ok: true, message: strings.Repeat("Z", 110)},
		{name: "presence-gate", message: "missing"},
	}
	for _, width := range []int{30, 48, 60, 80, 100} {
		for _, n := range []int{4, 5} {
			var out strings.Builder
			if doctorPanel(&out, checks[:n], width, nil) != (n == 4) {
				t.Fatal("changed doctor exit verdict")
			}
			s := out.String()
			if n == 5 && (!strings.Contains(s, "REQUIRED FAILURES") || !strings.Contains(s, "presence-gate") || !strings.Contains(s, "missing") || strings.Index(s, "missing") > strings.Index(s, "bitwarden")) {
				t.Fatalf("required failure not first: %s", s)
			}
			if lipgloss.Width(s) > width || strings.Contains(s, "\x1b") {
				t.Fatalf("width %d: %q", width, s)
			}
			for _, part := range []string{"3 passed", "1 optional", "help text", "install instructions", "future-check", "native"} {
				if !strings.Contains(s, part) {
					t.Fatalf("missing %s: %s", part, s)
				}
			}
			if strings.Count(s, "Z") != 110 {
				t.Fatalf("lost detail: %s", s)
			}
			if strings.Index(s, "bitwarden") > strings.Index(s, "backend") {
				t.Fatal("warning buried")
			}
		}
	}
}

func TestDoctorOrderedReveal(t *testing.T) {
	checks := []checkResult{
		{name: "agent-fit", ok: true, message: "agents\nfirst hint\nsecond hint"},
		{name: "backend", ok: true, message: "native"},
		{name: "presence-gate", message: "missing"},
	}
	var instant, paced strings.Builder
	plainOK := doctorPanel(&instant, checks, 80, nil)
	var snapshots []string
	var elapsed time.Duration
	pacedOK := doctorPanel(&paced, checks, 80, func(d time.Duration) {
		if d <= 0 {
			t.Fatal("expected positive pause")
		}
		elapsed += d
		snapshots = append(snapshots, paced.String())
	})
	if plainOK || pacedOK || instant.String() != paced.String() {
		t.Fatal("pacing changed report or verdict")
	}
	if elapsed > time.Second {
		t.Fatalf("short report delayed %s", elapsed)
	}
	for _, pair := range [][2]string{{"1 failed", "missing"}, {"missing", "native"}, {"native", "agents"}, {"agents", "first hint"}, {"first hint", "second hint"}} {
		found := false
		for _, s := range snapshots {
			if strings.Contains(s, pair[0]) && !strings.Contains(s, pair[1]) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no visible step between %q and %q", pair[0], pair[1])
		}
	}
}
