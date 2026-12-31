package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func TestTUIUpdateReview(t *testing.T) {
	old := version
	version = "v1.2.3"
	t.Cleanup(func() { version = old })
	fr := &fakeRelease{tag: "v1.2.4", tarball: []byte("fixture")}
	u, _ := newTestUpdater(newFakeGitHub(t, fr), version)
	m := tuiModel{width: 30, height: 12, items: tuiSampleItems()}
	cmd := m.update.check(u)
	if !strings.Contains(m.View().Content, "Checking GitHub") {
		t.Fatal("no pending indicator")
	}
	m, dup := tuiSend(t, m, tuiRune('c'))
	if dup != nil {
		t.Fatal("second simultaneous check")
	}
	m, _ = tuiSend(t, m, cmd())
	hash := sha256Hex(fr.tarball)
	for _, w := range []int{20, 30, 40, 80} {
		m, _ = tuiSend(t, m, tea.WindowSizeMsg{Width: w, Height: 12})
		content := m.View().Content
		if !strings.Contains(content, "Verified "+fr.tag) || !strings.Contains(content, "i Install") ||
			!strings.Contains(strings.ReplaceAll(content, "\n", ""), hash) ||
			strings.Contains(content, "\x1b") || strings.Contains(content, "openrouter") {
			t.Fatalf("invalid review:\n%s", content)
		}
		for _, line := range strings.Split(content, "\n") {
			if lipgloss.Width(line) > w {
				t.Fatalf("overflows %d: %q", w, line)
			}
		}
	}
	for _, key := range []tea.KeyPressMsg{tuiSpecial(tea.KeyEscape), tuiSpecial(tea.KeyEnter), tuiRune('q')} {
		canceled, _ := tuiSend(t, m, key)
		canceled, _ = tuiSend(t, canceled, tuiRune('i'))
		if len(canceled.actionArgs()) > 0 {
			t.Fatalf("%s did not dismiss review", key.String())
		}
	}
	small, _ := tuiSend(t, m, tea.WindowSizeMsg{Width: 20, Height: 9})
	small, _ = tuiSend(t, small, tuiRune('i'))
	if len(small.actionArgs()) != 0 {
		t.Fatal("installed without visible hash")
	}
	confirmed, quit := tuiSend(t, m, tuiRune('i'))
	if quit == nil || !slices.Equal(confirmed.actionArgs(), []string{"update", "--version", fr.tag, "--expected-sha256", hash}) {
		t.Fatalf("not pinned: %v", confirmed.actionArgs())
	}
	opts, err := parseUpdateArgs(confirmed.actionArgs()[1:])
	if err != nil || opts.version != fr.tag || opts.expectedHash != hash || opts.force || opts.check {
		t.Fatalf("CLI handoff: %+v, %v", opts, err)
	}
	for _, bad := range []string{"v1.2.4 --force", "v1.2.4-", "1.2.4", "v1.2.3", "v1.2.1", "v1.2.4-rc.1", "v1.2.4\n"} {
		modified := confirmed
		modified.update.tag = bad
		if len(modified.actionArgs()) != 0 {
			t.Errorf("accepted tag %q", bad)
		}
	}
	confirmed.update.hash += " --force"
	if len(confirmed.actionArgs()) != 0 {
		t.Error("accepted invalid digest")
	}
}

func TestTUIUnpinnedRelease(t *testing.T) {
	u, _ := newTestUpdater(newFakeGitHub(t, &fakeRelease{tag: "v0.7.3", unpinned: true, tarball: []byte("fixture")}), "v0.7.3-12-gfa9a0b0")
	var state tuiUpdate
	msg := state.check(u)().(tuiUpdateMsg)
	if msg.status != "Unpinned release · install blocked" || msg.tag != "" || msg.hash != "" {
		t.Fatalf("unexpected check: %+v", msg)
	}
	if err := u.run(t.Context(), updateOptions{force: true}); err == nil || !strings.Contains(err.Error(), "no pinned commit") {
		t.Fatalf("expected refusal, got %v", err)
	}
}

func TestTUIUpdateCheckOnly(t *testing.T) {
	for _, tc := range []struct{ current, tag, digest, want string }{
		{"dev", "v1.2.4", "", "check only"},
		{"v1.2.3-2-gabc123", "v1.2.4", "", "check only"},
		{"v1.2.4", "v1.2.4", "", "up to date"},
		{"v1.2.5", "v1.2.4", "", "up to date"},
		{"v1.2.3", "v1.2.4-rc.1", "", "Could not verify"},
		{"v1.2.3", "v1.2.4", "sha256:" + strings.Repeat("0", 64), "Could not verify"},
	} {
		u, _ := newTestUpdater(newFakeGitHub(t, &fakeRelease{tag: tc.tag, tarball: []byte("fixture"), binAssetDig: tc.digest}), tc.current)
		m := tuiModel{width: 40, height: 16}
		cmd := m.update.check(u)
		m, _ = tuiSend(t, m, cmd())
		m, _ = tuiSend(t, m, tuiRune('i'))
		if m.action != "" || m.update.tag != "" || !strings.Contains(m.View().Content, tc.want) {
			t.Fatalf("%+v: %+v", tc, m.update)
		}
	}
}

func TestTUIUpdateCheckKeys(t *testing.T) {
	m := tuiModel{width: 40, height: 16, filterMode: true}
	for _, key := range "ci" {
		var cmd tea.Cmd
		m, cmd = tuiSend(t, m, tuiRune(key))
		if cmd != nil {
			t.Fatal("filter ran update action")
		}
	}
	if m.filter != "ci" {
		t.Fatal("filter lost keys")
	}
	m, _ = tuiSend(t, m, tuiSpecial(tea.KeyEscape))
	m, cmd := tuiSend(t, m, tuiRune('c'))
	if cmd == nil || m.update.cancel == nil {
		t.Fatal("check not scheduled")
	}
	id := m.update.id
	m, _ = tuiSend(t, m, tuiSpecial(tea.KeyEscape))
	if m.update.cancel != nil || m.update.status != "" {
		t.Fatal("check not canceled")
	}
	m, _ = tuiSend(t, m, tuiRune('c'))
	defer m.update.dismiss()
	m, _ = tuiSend(t, m, tuiUpdateMsg{id: id, tag: "v1.2.4", hash: strings.Repeat("a", 64)})
	if m.update.tag != "" || m.update.cancel == nil {
		t.Fatal("stale check replaced new check")
	}
}

func TestTUIUpdateMouse(t *testing.T) {
	old := version
	version = "v1.2.3"
	t.Cleanup(func() { version = old })
	m := tuiModel{width: 20, height: 10}
	check := tea.MouseClickMsg{X: len(checkLabel) - 1, Y: 8, Button: tea.MouseLeft}
	v := m.View()
	if v.MouseMode != tea.MouseModeCellMotion || v.OnMouse == nil || !strings.HasPrefix(strings.Split(v.Content, "\n")[8], checkLabel) {
		t.Fatalf("check target missing: %s", v.Content)
	}
	for _, event := range []tea.MouseMsg{
		tea.MouseClickMsg{X: len(checkLabel), Y: 8, Button: tea.MouseLeft},
		tea.MouseClickMsg{X: 0, Y: 9, Button: tea.MouseLeft},
		tea.MouseClickMsg{X: 0, Y: 8, Button: tea.MouseRight},
		tea.MouseReleaseMsg(check),
	} {
		if v.OnMouse(event) != nil {
			t.Fatalf("unexpected hit: %v", event)
		}
	}
	click := v.OnMouse(check)
	if click == nil {
		t.Fatal("missed Check")
	}
	m, cmd := tuiSend(t, m, click())
	if cmd == nil || m.update.cancel == nil || m.View().OnMouse != nil {
		t.Fatal("check did not start or buttons still active")
	}
	hash := strings.Repeat("a", 64)
	m, _ = tuiSend(t, m, tuiUpdateMsg{id: m.update.id, status: "Verified v1.2.4", tag: "v1.2.4", hash: hash})
	v = m.View()
	if v.OnMouse == nil || v.OnMouse(check) != nil || !strings.HasPrefix(strings.Split(v.Content, "\n")[9], installLabel) {
		t.Fatalf("unsafe or absent install target: %s", v.Content)
	}
	m, cmd = tuiSend(t, m, click())
	if cmd != nil || m.action != "" {
		t.Fatal("stale check click replayed")
	}
	if v.OnMouse(tea.MouseClickMsg{X: len(installLabel), Y: 9, Button: tea.MouseLeft}) != nil {
		t.Fatal("outside Install")
	}
	install := v.OnMouse(tea.MouseClickMsg{X: 0, Y: 9, Button: tea.MouseLeft})
	if install == nil {
		t.Fatal("missed Install")
	}
	small, _ := tuiSend(t, m, tea.WindowSizeMsg{Width: 20, Height: 9})
	small, cmd = tuiSend(t, small, install())
	if small.View().OnMouse != nil || cmd != nil || small.action != "" {
		t.Fatal("installation while hidden")
	}
	m, cmd = tuiSend(t, m, install())
	if cmd == nil || !slices.Equal(m.actionArgs(), []string{"update", "--version", "v1.2.4", "--expected-sha256", hash}) {
		t.Fatal("install click lost pins")
	}
	for _, disabled := range []tuiModel{{width: 16, height: 20}, {width: 80, height: 5}, {width: 80, height: 20, filterMode: true}} {
		if disabled.View().OnMouse != nil {
			t.Fatal("active hidden Check target")
		}
	}
}

func TestTUIUpdateTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()
	u, _ := newTestUpdater(srv, "v1.2.3")
	u.client.Timeout = 50 * time.Millisecond
	m := tuiModel{width: 40, height: 16}
	cmd := m.update.check(u)
	m, _ = tuiSend(t, m, cmd())
	if m.update.cancel != nil || !strings.Contains(m.View().Content, "timed out") || strings.Contains(m.View().Content, srv.URL) {
		t.Fatal(m.View().Content)
	}
}
