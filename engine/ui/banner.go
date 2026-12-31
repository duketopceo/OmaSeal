package ui

import (
	"fmt"
	"io"
	"os"
	"strings"

	"charm.land/lipgloss/v2"
	"golang.org/x/term"
)

// The keyhole mark from assets/brand/logo.svg — a rounded square holding a
// keyhole (circle over a trapezoid) — redrawn in block characters.
var mark = []string{
	"╭─────╮",
	"│ ▄█▄ │",
	"│ ▀█▀ │",
	"│ ▟█▙ │",
	"╰─────╯",
}

// Banner draws the mark, wordmark and a version line to w. It is a no-op
// unless w is an interactive terminal, so it can never reach a pipe, a log,
// an MCP stdio stream or a plugin.
func Banner(w io.Writer, version, target string) {
	if !Fancy(w) {
		return
	}
	write(w, bannerText(w, Width(w), version, target))
}

func Width(w io.Writer) int {
	if f, ok := w.(*os.File); ok {
		if cols, _, err := term.GetSize(int(f.Fd())); err == nil && cols > 0 {
			return min(cols, 100)
		}
	}
	return 80
}

func bannerText(w io.Writer, cols int, version, target string) string {
	var b strings.Builder
	meta := version + "  ·  " + target
	if cols >= ArtWidth()+4 {
		for _, line := range wordmark {
			r := []rune(line)
			at := min(len(r), WordmarkSealColumn)
			fmt.Fprintf(&b, "  %s%s\n", paint(w, headSt, string(r[:at])), Accent(w, string(r[at:])))
		}
		fmt.Fprintf(&b, "  %s  %s\n", Accent(w, "OmaSeal"), Dim(w, meta))
	} else if cols >= lipgloss.Width(meta)+12 {
		for i, line := range mark {
			right := ""
			switch i {
			case 1:
				right = Accent(w, "  OmaSeal")
			case 3:
				right = Dim(w, "  "+meta)
			}
			fmt.Fprintf(&b, "  %s%s\n", Accent(w, line), right)
		}
	} else {
		fmt.Fprintf(&b, "  %s\n%s\n", Accent(w, "▟█▙  OmaSeal"), Dim(w, Wrap(meta, cols, 2)))
	}
	return b.String()
}

// Wrap measures terminal cells, not bytes. Keep long paths and commands intact.
func Wrap(s string, cols, indent int) string {
	style := lipgloss.NewStyle().Width(max(1, cols-indent))
	lines := strings.Split(style.Render(s), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return Indent(strings.Join(lines, "\n"), indent)
}

func Section(w io.Writer, title string, cols int) {
	label := "  " + strings.ToUpper(title) + "  "
	if lipgloss.Width(label) > cols {
		for _, line := range strings.Split(Wrap(strings.ToUpper(title), cols, 2), "\n") {
			fmt.Fprintln(w, Accent(w, line))
		}
		return
	}
	fmt.Fprintf(w, "\n%s%s\n", Accent(w, label), Dim(w, strings.Repeat("─", max(0, cols-lipgloss.Width(label)-1))))
}

// Field keeps a status value on its own line if it would split in the right column.
func Field(w io.Writer, name, value string, cols int) {
	if cols < 20+lipgloss.Width(value) {
		fmt.Fprintln(w, Dim(w, "  "+name))
		indent := min(4, max(0, cols-20))
		if cut := strings.LastIndex(value, " "); cut > 0 && lipgloss.Width(value) > cols-indent && lipgloss.Width(value[cut+1:]) >= 20 {
			value = value[:cut] + "\n" + value[cut+1:]
		}
		fmt.Fprintln(w, Wrap(value, cols, indent))
		return
	}
	fmt.Fprintf(w, "  %s  %s\n", Dim(w, fmt.Sprintf("%-16s", name)), value)
}
