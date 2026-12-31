package ui

import "strings"

// wordmark is the OmaSeal logo drawn in ANSI Shadow block letters. It is
// reserved for interactive surfaces that have room for it; the compact mark in
// banner.go stays the default for one-line status output.
var wordmark = []string{
	` ██████╗ ███╗   ███╗ █████╗ ███████╗███████╗ █████╗ ██╗`,
	`██╔═══██╗████╗ ████║██╔══██╗██╔════╝██╔════╝██╔══██╗██║`,
	`██║   ██║██╔████╔██║███████║███████╗█████╗  ███████║██║`,
	`██║   ██║██║╚██╔╝██║██╔══██║╚════██║██╔══╝  ██╔══██║██║`,
	`╚██████╔╝██║ ╚═╝ ██║██║  ██║███████║███████╗██║  ██║███████╗`,
	` ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝╚══════╝`,
}

// ArtLines returns the large OmaSeal wordmark. Callers must not assume a
// specific terminal width; narrow layouts should fall back to the compact
// mark in Banner.
func ArtLines() []string {
	out := make([]string, len(wordmark))
	copy(out, wordmark)
	return out
}

// ArtWidth is the visible width of the large wordmark in terminal cells.
func ArtWidth() int {
	width := 0
	for _, line := range wordmark {
		if w := len([]rune(line)); w > width {
			width = w
		}
	}
	return width
}

// WordmarkSealColumn is the terminal cell where "Seal" starts in wordmark.
// Interactive surfaces color "Oma" and "Seal" separately to match the logo.
const WordmarkSealColumn = 28

// sealMark is the larger keyhole emblem used beside the wordmark in a hero
// header. It scales the compact mark from banner.go to the wordmark height.
var sealMark = []string{
	"╭─────────╮",
	"│  ▄███▄  │",
	"│ ▄█████▄ │",
	"│ ▀█████▀ │",
	"│    █    │",
	"│   ███   │",
	"│  █████  │",
	"│ ▟█████▙ │",
	"╰─────────╯",
}

// SealMarkLines returns the large keyhole emblem. Callers get a copy.
func SealMarkLines() []string {
	out := make([]string, len(sealMark))
	copy(out, sealMark)
	return out
}

// SealMarkWidth is the visible width of the large keyhole emblem.
func SealMarkWidth() int { return len([]rune(sealMark[0])) }

// HeroWidth is the visible width of the emblem, three-cell gap and wordmark.
func HeroWidth() int { return SealMarkWidth() + 3 + ArtWidth() }

// CompactMark returns the keyhole mark as a single line for narrow headers.
func CompactMark() string {
	return strings.Join(mark, "\n")
}
