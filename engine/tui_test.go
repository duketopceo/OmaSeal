package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func tuiRune(r rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: r, Text: string(r)}
}

func tuiSpecial(code rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: code}
}

func tuiSend(t *testing.T, m tuiModel, msg tea.Msg) (tuiModel, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(msg)
	got, ok := next.(tuiModel)
	if !ok {
		t.Fatalf("Update returned %T, want tuiModel", next)
	}
	return got, cmd
}

func tuiSampleItems() []Item {
	created := time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)
	accessed := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	tested := time.Date(2026, 12, 27, 9, 15, 0, 0, time.UTC)
	return []Item{
		{
			Service: "openrouter", Account: "default", Label: "Primary API key",
			Type: "api-key", Provider: "openrouter", Owned: true, Version: 2,
			CreatedAt: created, UpdatedAt: accessed, AccessCount: 7, LastAccessed: &accessed,
			LastTestVerdict: verdictValid, LastTestReason: "credit check passed", LastTestAt: &tested,
		},
		{
			Service: "github", Account: "pat", Label: "Repo token", Owned: true, Version: 1,
			CreatedAt: created, UpdatedAt: created, RotationFlagged: true, RotationReason: "quarterly rotation",
		},
		{
			Service: "anthropic", Account: "work", Label: "Analysis key", Owned: true, Version: 3,
			CreatedAt: created, UpdatedAt: created,
		},
	}
}

func TestTUIRendersSecretsMetadataOnly(t *testing.T) {
	now := time.Date(2026, 12, 28, 13, 0, 0, 0, time.UTC)
	m := tuiModel{
		width: 100, height: 32, color: false, tab: tabSecrets,
		items: tuiSampleItems(), agentMode: "ask",
		sessionActive: true, sessionUntil: now.Add(15 * time.Minute),
	}
	content := m.View().Content
	wants := []string{
		"OmaSeal",
		"openrouter",
		"default",
		"Primary API key",
		"github",
		"pat",
		"ROTATE",
		"session: unlocked until",
		"mode: ask",
		"flagged: 1",
		"api-key:openrouter",
		"last test: valid (credit check passed)",
		"rotation: clear",
	}
	for _, want := range wants {
		if !strings.Contains(content, want) {
			t.Errorf("view missing %q\n%s", want, content)
		}
	}
	if strings.Contains(content, "\x1b[") {
		t.Error("plain view contains ANSI escapes")
	}
	lines := strings.Split(content, "\n")
	if len(lines) != 32 {
		t.Errorf("view has %d lines, want 32", len(lines))
	}
	for i, line := range lines {
		if w := lipgloss.Width(line); w > 100 {
			t.Errorf("line %d width %d exceeds 100: %q", i, w, line)
		}
	}
}

func TestTUIFreshStoreNeverPrompts(t *testing.T) {
	mcpFixture(t)
	old := stdinIsTTY
	stdinIsTTY = func() bool { return true }
	t.Cleanup(func() { stdinIsTTY = old })
	ns := newNativeStoreAt(t.TempDir(), agentRuntimeDir())
	ns.prompt = func(string) (string, error) {
		t.Fatal("dashboard attempted native initialization")
		return "", errors.New("unexpected prompt")
	}
	currentStore = ns
	msg := loadTUISecrets()().(tuiSecretsMsg)
	if msg.err != nil || len(msg.items) != 0 {
		t.Fatalf("fresh dashboard: %v", msg.err)
	}
}

func TestTUIActionHandoff(t *testing.T) {
	for key, want := range map[rune]string{'s': "settings", 'u': "agent unlock", 'p': "requests"} {
		m, cmd := tuiSend(t, tuiModel{}, tuiRune(key))
		if cmd == nil || m.action != want {
			t.Fatalf("%c action: %s", key, m.action)
		}
		m, _ = tuiSend(t, tuiModel{filterMode: true}, tuiRune(key))
		if m.action != "" || m.filter != string(key) {
			t.Fatal("filter triggered action")
		}
	}
}

func TestTUIFilterNavigationAndTabs(t *testing.T) {
	m := tuiModel{width: 100, height: 30, color: false, tab: tabSecrets, agentMode: "ask"}
	m, _ = tuiSend(t, m, tuiSecretsMsg{items: tuiSampleItems()})
	if len(m.items) != 3 {
		t.Fatalf("items = %d, want 3", len(m.items))
	}

	m, _ = tuiSend(t, m, tuiRune('j'))
	if m.cursor != 1 {
		t.Fatalf("cursor after j = %d, want 1", m.cursor)
	}
	m, _ = tuiSend(t, m, tuiSpecial(tea.KeyUp))
	if m.cursor != 0 {
		t.Fatalf("cursor after up = %d, want 0", m.cursor)
	}
	m, _ = tuiSend(t, m, tuiRune('/'))
	if !m.filterMode {
		t.Fatal("/ did not enter filter mode")
	}
	m, _ = tuiSend(t, m, tuiRune('h'))
	m, _ = tuiSend(t, m, tuiRune('u'))
	if m.filter != "hu" {
		t.Fatalf("filter = %q, want hu", m.filter)
	}
	m, _ = tuiSend(t, m, tuiSpecial(tea.KeyEnter))
	if m.filterMode {
		t.Fatal("enter did not close filter mode")
	}
	if got := m.filteredSecrets(); len(got) != 1 || got[0].Service != "github" {
		t.Fatalf("filtered = %+v, want only github", got)
	}
	view := m.View().Content
	if !strings.Contains(view, "github") || strings.Contains(view, "openrouter") {
		t.Errorf("filtered view wrong:\n%s", view)
	}
	if !strings.Contains(view, "secrets: 1/3") {
		t.Errorf("summary missing filtered count:\n%s", view)
	}

	m, _ = tuiSend(t, m, tuiSpecial(tea.KeyEscape))
	if m.filter != "" || m.filterMode {
		t.Fatalf("esc did not clear filter: %q mode=%v", m.filter, m.filterMode)
	}
	if !strings.Contains(m.View().Content, "openrouter") {
		t.Error("cleared filter did not restore full list")
	}

	m, cmd := tuiSend(t, m, tuiRune('2'))
	if m.tab != tabDoctor || cmd == nil || !m.loadingDoctor {
		t.Fatalf("switching to doctor: tab=%v cmd=%v loading=%v", m.tab, cmd != nil, m.loadingDoctor)
	}
	checks := []checkResult{
		{name: "binary", ok: true, message: "omaseal dev"},
		{name: "backup", ok: false, optional: true, message: "no backup configured"},
		{name: "secret-service", ok: false, message: "dbus is unavailable"},
	}
	m, _ = tuiSend(t, m, tuiDoctorMsg{checks: checks})
	if m.loadingDoctor || !m.doctorLoaded || len(m.checks) != 3 {
		t.Fatalf("doctor message not applied: %+v", m)
	}
	dview := m.View().Content
	for _, want := range []string{"3 checks", "1 ok", "1 warnings", "1 required failing", "secret-service", "dbus is unavailable"} {
		if !strings.Contains(dview, want) {
			t.Errorf("doctor view missing %q\n%s", want, dview)
		}
	}
	m, _ = tuiSend(t, m, tuiRune('G'))
	if m.doctorCursor != 2 {
		t.Fatalf("doctor G cursor = %d, want 2", m.doctorCursor)
	}

	m, _ = tuiSend(t, m, tuiRune('3'))
	if m.tab != tabHelp {
		t.Fatalf("tab = %v, want help", m.tab)
	}
	m, _ = tuiSend(t, m, tuiRune('G'))
	hview := m.View().Content
	if !strings.Contains(hview, "omaseal set / get / rm") {
		t.Errorf("help G did not reach commands:\n%s", hview)
	}
}

func TestTUISmallTerminalsDoNotOverflow(t *testing.T) {
	sizes := [][2]int{{30, 12}, {40, 16}, {50, 20}, {60, 22}, {80, 26}, {120, 40}}
	for _, size := range sizes {
		width, height := size[0], size[1]
		for _, color := range []bool{false, true} {
			m := tuiModel{
				width: width, height: height, color: color, tab: tabSecrets,
				items: tuiSampleItems(), agentMode: "ask",
				checks: []checkResult{
					{name: "binary", ok: true, message: "omaseal dev (unknown) linux/amd64"},
					{name: "secret-service", ok: false, message: "cannot reach the user session bus; this is a deliberately long message to exercise wrapping and detail width limits"},
				},
				doctorLoaded: true,
			}
			for _, tab := range []tuiTab{tabSecrets, tabDoctor, tabHelp} {
				m.tab = tab
				content := m.View().Content
				lines := strings.Split(content, "\n")
				if len(lines) != height {
					t.Fatalf("%dx%d tab %v: got %d lines", width, height, tab, len(lines))
				}
				for i, line := range lines {
					if w := lipgloss.Width(line); w > width {
						t.Errorf("%dx%d tab %v line %d width %d > %d: %q", width, height, tab, i, w, width, line)
					}
				}
			}
		}
	}
}

func TestTUIRefreshErrorAndSessionState(t *testing.T) {
	m := tuiModel{width: 100, height: 30, color: false, tab: tabSecrets, agentMode: "ask"}
	m, _ = tuiSend(t, m, tuiSecretsMsg{items: tuiSampleItems()})
	m, _ = tuiSend(t, m, tuiSessionMsg{mode: "lock", active: false})
	if !strings.Contains(m.View().Content, "session: off · mode: lock") {
		t.Errorf("session line wrong:\n%s", m.View().Content)
	}

	m, cmd := tuiSend(t, m, tuiRune('r'))
	if cmd == nil || !m.loadingSecrets {
		t.Fatalf("r did not start refresh: cmd=%v loading=%v", cmd != nil, m.loadingSecrets)
	}
	m, _ = tuiSend(t, m, tuiSecretsMsg{err: errors.New("keyring offline")})
	if m.loadingSecrets {
		t.Fatal("loading flag stuck after error")
	}
	if len(m.items) != 3 {
		t.Fatalf("error dropped the last good index: %d items", len(m.items))
	}
	view := m.View().Content
	if !strings.Contains(view, "error: keyring offline") {
		t.Errorf("error status missing:\n%s", view)
	}

	m, _ = tuiSend(t, m, tuiSpecial(tea.KeyTab))
	if m.tab != tabDoctor {
		t.Fatalf("tab after tab = %v, want doctor", m.tab)
	}
	m, _ = tuiSend(t, m, tuiDoctorMsg{})
	m, cmd = tuiSend(t, m, tuiRune('r'))
	if cmd == nil || !m.loadingDoctor {
		t.Fatalf("doctor r did not start checks: cmd=%v loading=%v", cmd != nil, m.loadingDoctor)
	}
	m, _ = tuiSend(t, m, tuiRune('q'))
	_ = m
}

func TestTUIInitReturnsCommands(t *testing.T) {
	m := tuiModel{width: 100, height: 30, agentMode: "ask"}
	if m.Init() == nil {
		t.Fatal("Init returned nil; expected secret and session load commands")
	}
}
