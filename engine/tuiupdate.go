package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbletea/v2"
)

type tuiUpdate struct {
	id                uint64
	cancel            context.CancelFunc
	status, tag, hash string
}

type tuiUpdateMsg struct {
	id                uint64
	status, tag, hash string
}

const (
	checkLabel   = "[c Check updates]"
	installLabel = "[i Install]"
)

type tuiUpdateClick struct {
	key        rune
	row, width int
	id         uint64
}

func (m tuiModel) updateButton() *tuiUpdateClick {
	if m.filterMode || m.update.cancel != nil {
		return nil
	}
	if m.update.tag != "" {
		if !m.canInstallUpdate() {
			return nil
		}
		// A second click on Check must never land on Install.
		return &tuiUpdateClick{'i', m.height - 1, len(installLabel), m.update.id}
	}
	if m.width < len(checkLabel) || m.height < 6 {
		return nil
	}
	return &tuiUpdateClick{'c', m.height - 2, len(checkLabel), m.update.id}
}

func (b tuiUpdateClick) onMouse(event tea.MouseMsg) tea.Cmd {
	click, ok := event.(tea.MouseClickMsg)
	if !ok || click.Button != tea.MouseLeft || click.Mod != 0 ||
		click.Y != b.row || click.X < 0 || click.X >= b.width {
		return nil
	}
	return func() tea.Msg { return b }
}

func (m tuiModel) checkHint(width int, hint string) string {
	if button := m.updateButton(); button != nil && button.key == 'c' {
		return m.apply(tuiSelectedStyle, checkLabel) + m.apply(tuiDimStyle, truncatePlain("  "+hint, width-len(checkLabel)))
	}
	return m.apply(tuiDimStyle, truncatePlain(hint, width))
}

func (s *tuiUpdate) dismiss() {
	if s.cancel != nil {
		s.cancel()
	}
	*s = tuiUpdate{id: s.id}
}

// Explicit pins let the CLI select older releases. The dashboard must be
// stricter: neither git-describe builds nor prereleases are stable versions.
func tuiStableTag(tag string) bool {
	n, _, ok := parseReleaseVersion(tag)
	return ok && tag == fmt.Sprintf("v%d.%d.%d", n[0], n[1], n[2])
}

func (s *tuiUpdate) check(u *updater) tea.Cmd {
	if s.cancel != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	id := s.id + 1
	*s = tuiUpdate{id: id, cancel: cancel, status: "Checking GitHub…"}
	return func() tea.Msg {
		defer cancel()
		// Keep private build identifiers out of the updater's User-Agent.
		checker := *u
		current := checker.current
		if !tuiStableTag(current) {
			checker.current = "dev"
		}
		plan, err := checker.prepare(ctx, "")
		msg := tuiUpdateMsg{id: id}
		switch {
		case errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded:
			msg.status = "Update check timed out"
		case errors.Is(err, errUnpinnedRelease):
			msg.status = "Unpinned release · install blocked"
		case err != nil || ctx.Err() != nil || !tuiStableTag(plan.Tag):
			// Raw transport errors can include URLs and untrusted response text.
			msg.status = "Could not verify release"
		case !tuiStableTag(current):
			msg.status = "Dev build · check only · " + plan.Tag
		case compareVersions(current, plan.Tag) >= 0:
			msg.status = "Already up to date"
		default:
			msg.status, msg.tag, msg.hash = "Verified "+plan.Tag, plan.Tag, plan.ExpectedHash
		}
		return msg
	}
}

func (m tuiModel) canInstallUpdate() bool {
	tag := m.update.tag
	hash, err := digestHex("sha256:" + m.update.hash)
	return err == nil && hash == m.update.hash && !m.filterMode && m.update.cancel == nil && tuiStableTag(version) &&
		tuiStableTag(tag) && compareVersions(version, tag) < 0 &&
		m.width >= max(20, len("Verified ")+len(tag)) && m.height >= 6+(len(hash)+m.width-1)/m.width
}

func (m tuiModel) updateReview(width, height int) []string {
	if !m.canInstallUpdate() {
		return fitLines([]string{truncatePlain("Enlarge to install", width), truncatePlain("esc back", width)}, height)
	}
	lines := []string{
		m.apply(tuiHeadStyle, "OmaSeal / Update"),
		truncatePlain("Current  "+version, width),
		m.apply(tuiAccentStyle, "Verified "+m.update.tag),
		"",
		"Archive SHA-256",
	}
	for hash := m.update.hash; hash != ""; {
		n := min(width, len(hash))
		lines = append(lines, m.apply(tuiDimStyle, hash[:n]))
		hash = hash[n:]
	}
	lines = fitLines(lines, height-1)
	return append(lines, m.apply(tuiSelectedStyle, installLabel)+m.apply(tuiDimStyle, " esc back"))
}

func (m tuiModel) updateFooter(width int) (string, string) {
	hint, status := "esc close", m.update.status
	if m.update.cancel != nil {
		hint = "esc cancel"
	}
	return m.checkHint(width, hint), m.apply(tuiAccentStyle, truncatePlain(status, width))
}

func (m tuiModel) actionArgs() []string {
	if m.action == "update" {
		if !m.canInstallUpdate() {
			return nil
		}
		return []string{"update", "--version", m.update.tag, "--expected-sha256", m.update.hash}
	}
	return strings.Fields(m.action)
}
