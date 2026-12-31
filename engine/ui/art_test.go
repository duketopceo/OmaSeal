package ui

import (
	"io"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
)

func TestResponsiveBanner(t *testing.T) {
	for _, width := range []int{26, 40, 56, 64, 100} {
		s := bannerText(io.Discard, width, "v0.7.3-11-g296926f", "linux/arm64")
		if lipgloss.Width(s) > width || !strings.Contains(s, "OmaSeal") || !strings.Contains(s, "linux/arm64") || strings.Contains(s, "\x1b") {
			t.Fatalf("%d: %q", width, s)
		}
		if strings.Contains(s, "██╔") != (width >= ArtWidth()+4) {
			t.Fatal("wrong art size")
		}
	}
}

func TestNarrowSectionAndExpiry(t *testing.T) {
	for _, width := range []int{24, 32, 52} {
		var out strings.Builder
		Section(&out, "▟█▙  OmaSeal / Unlock settings", width)
		if lipgloss.Width(out.String()) > width {
			t.Errorf("overflow at %d", width)
		}
	}
	const expiry = "2026-12-31T12:00:00Z"
	for _, cols := range []int{24, 32, 52, 80} {
		var out strings.Builder
		Field(&out, "session", "active until "+expiry, cols)
		if !strings.Contains(out.String(), expiry) || lipgloss.Width(out.String()) > cols {
			t.Errorf("split timestamp %d: %q", cols, out.String())
		}
	}
}

func TestArtLinesAreStableAndCopied(t *testing.T) {
	lines := ArtLines()
	if len(lines) != 6 {
		t.Fatalf("expected 6 wordmark lines, got %d", len(lines))
	}
	for i, line := range lines {
		if line == "" {
			t.Fatalf("line %d is empty", i)
		}
	}
	lines[0] = "mutated"
	if ArtLines()[0] == "mutated" {
		t.Fatal("ArtLines returned the package slice")
	}
	if ArtWidth() == 0 {
		t.Fatal("ArtWidth returned zero")
	}
	if CompactMark() == "" {
		t.Fatal("CompactMark returned empty")
	}
}

func TestSealMarkAndHeroWidth(t *testing.T) {
	lines := SealMarkLines()
	if len(lines) != 9 {
		t.Fatalf("expected 9 seal mark lines, got %d", len(lines))
	}
	for i, line := range lines {
		if got := len([]rune(line)); got != SealMarkWidth() {
			t.Errorf("seal line %d width %d, want %d", i, got, SealMarkWidth())
		}
	}
	if SealMarkWidth() != 11 {
		t.Fatalf("seal mark width = %d, want 11", SealMarkWidth())
	}
	if HeroWidth() != ArtWidth()+3+SealMarkWidth() {
		t.Fatalf("hero width = %d, want art + gap + seal", HeroWidth())
	}
	if CompactMark() != strings.Join(mark, "\n") {
		t.Fatal("compact mark diverged from banner mark")
	}
	lines[0] = "mutated"
	if SealMarkLines()[0] == "mutated" {
		t.Fatal("SealMarkLines returned the package slice")
	}
}

func TestWordmarkSealColumnSplitsEveryLine(t *testing.T) {
	for i, line := range ArtLines() {
		runes := []rune(line)
		if len(runes) <= WordmarkSealColumn {
			t.Fatalf("wordmark line %d has %d runes; split at %d is out of range", i, len(runes), WordmarkSealColumn)
		}
		if strings.TrimSpace(string(runes[:WordmarkSealColumn])) == "" {
			t.Errorf("wordmark line %d has an empty Oma half", i)
		}
		if strings.TrimSpace(string(runes[WordmarkSealColumn:])) == "" {
			t.Errorf("wordmark line %d has an empty Seal half", i)
		}
	}
}
