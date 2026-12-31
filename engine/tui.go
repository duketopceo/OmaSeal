package main

import (
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/duketopceo/OmaSeal/engine/ui"
	"golang.org/x/term"
)

// The console is deliberately metadata-only: it reads the same enriched list
// that powers `omaseal ls`, plus doctor probes and agent-session state. It
// never calls Get, so a TUI refresh cannot unlock a store or load a value into
// process memory.

type tuiTab int

const (
	tabSecrets tuiTab = iota
	tabDoctor
	tabHelp
)

const tuiTabCount = 3

var (
	tuiAccentStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("6")).Bold(true)
	tuiHeadStyle     = lipgloss.NewStyle().Bold(true)
	tuiDimStyle      = lipgloss.NewStyle().Faint(true)
	tuiErrStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("1")).Bold(true)
	tuiSelectedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("6")).Bold(true)
)

type tuiSecretsMsg struct {
	items []Item
	err   error
}

type tuiDoctorMsg struct {
	checks []checkResult
}

type tuiSessionMsg struct {
	detail string
	mode   string
	until  time.Time
	active bool
}

type tuiModel struct {
	width  int
	height int
	color  bool
	tab    tuiTab

	items          []Item
	cursor         int
	filter         string
	filterMode     bool
	loadingSecrets bool
	secretErr      string

	checks        []checkResult
	doctorCursor  int
	doctorLoaded  bool
	loadingDoctor bool

	agentMode     string
	sessionDetail string
	action        string
	sessionUntil  time.Time
	sessionActive bool
	update        tuiUpdate

	helpScroll int
}

func newTUIModel(color bool) tuiModel {
	return tuiModel{
		width:     100,
		height:    30,
		color:     color,
		agentMode: loadAgentPolicyOrDefault().Mode,
	}
}

func handleTUI() {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Fprintln(os.Stderr, "error: omaseal tui needs an interactive terminal")
		os.Exit(1)
	}
	color := os.Getenv("NO_COLOR") == "" && term.IsTerminal(int(os.Stdout.Fd()))
	p := tea.NewProgram(newTUIModel(color))
	final, err := p.Run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	// Leave raw mode before handing control to a prompt or settings wizard.
	if model, ok := final.(tuiModel); ok {
		if args := model.actionArgs(); len(args) != 0 {
			runLegacy(args)
		}
	}
}

func loadTUISecrets() tea.Cmd {
	return func() tea.Msg {
		list := List
		if ns, ok := currentStore.(*nativeStore); ok {
			list = ns.listMetadata
		}
		items, _, err := enrichListing(list, "", "")
		return tuiSecretsMsg{items: items, err: err}
	}
}

func loadTUIDoctor() tea.Cmd {
	return func() tea.Msg { return tuiDoctorMsg{checks: doctorChecks()} }
}

func loadTUISession() tea.Cmd {
	return func() tea.Msg {
		p := loadAgentPolicyOrDefault()
		detail := workdayDuration(p) + " · " + workdayRoute(p.PromptRoute)
		if requestPending() {
			detail = "Approval pending · " + detail
		}
		until, ok := readSessionExpiry()
		return tuiSessionMsg{
			mode:   p.Mode,
			detail: detail,
			until:  until,
			active: ok && time.Now().Before(until),
		}
	}
}

func (m tuiModel) Init() tea.Cmd {
	return tea.Batch(loadTUISecrets(), loadTUISession())
}

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.clampHelpScroll()
		return m, nil
	case tuiSecretsMsg:
		m.loadingSecrets = false
		if msg.err != nil {
			m.secretErr = oneLine(msg.err.Error())
		} else {
			m.secretErr = ""
			m.items = msg.items
		}
		m.clampCursor()
		return m, nil
	case tuiDoctorMsg:
		m.loadingDoctor = false
		m.doctorLoaded = true
		m.checks = msg.checks
		m.clampDoctorCursor()
		return m, nil
	case tuiSessionMsg:
		m.agentMode = msg.mode
		m.sessionDetail = msg.detail
		m.sessionUntil = msg.until
		m.sessionActive = msg.active
		return m, nil
	case tuiUpdateMsg:
		if m.update.cancel != nil && msg.id == m.update.id {
			m.update.cancel()
			m.update.cancel = nil
			m.update.status, m.update.tag, m.update.hash = msg.status, msg.tag, msg.hash
		}
		return m, nil
	case tuiUpdateClick:
		// A click is tied to the rendered view, not a later release or resize.
		if button := m.updateButton(); button != nil && *button == msg {
			return m.handleKey(tea.KeyPressMsg{Code: msg.key, Text: string(msg.key)})
		}
		return m, nil
	case tea.KeyPressMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m tuiModel) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key == "ctrl+c" {
		m.update.dismiss()
		return m, tea.Quit
	}
	if m.filterMode {
		return m.handleFilterKey(msg, key)
	}
	if m.update.tag != "" && key != "i" && key != "c" && key != "esc" {
		m.update.dismiss()
	}
	switch key {
	case "c":
		cmd := m.update.check(newUpdater())
		return m, cmd
	case "i":
		if m.canInstallUpdate() {
			m.action = "update"
			return m, tea.Quit
		}
		return m, nil
	case "esc":
		if m.update.status != "" {
			m.update.dismiss()
			return m, nil
		}
	case "u", "s", "p":
		m.update.dismiss()
		m.action = map[string]string{"u": "agent unlock", "s": "settings", "p": "requests"}[key]
		return m, tea.Quit
	case "q":
		m.update.dismiss()
		return m, tea.Quit
	case "?":
		m.tab = tabHelp
		return m, nil
	case "tab":
		m.tab = tuiTab((int(m.tab) + 1) % tuiTabCount)
		return m.ensureTabLoaded()
	case "shift+tab":
		m.tab = tuiTab((int(m.tab) + tuiTabCount - 1) % tuiTabCount)
		return m.ensureTabLoaded()
	case "1":
		m.tab = tabSecrets
		return m, nil
	case "2":
		m.tab = tabDoctor
		return m.ensureTabLoaded()
	case "3":
		m.tab = tabHelp
		return m, nil
	}

	switch m.tab {
	case tabSecrets:
		switch key {
		case "j", "down":
			m.cursor++
		case "k", "up":
			m.cursor--
		case "g":
			m.cursor = 0
		case "G":
			m.cursor = len(m.filteredSecrets()) - 1
		case "/":
			m.filterMode = true
		case "esc":
			if m.filter != "" {
				m.filter = ""
				m.cursor = 0
			}
		case "r":
			m.loadingSecrets = true
			m.secretErr = ""
			return m, tea.Batch(loadTUISecrets(), loadTUISession())
		}
		m.clampCursor()
	case tabDoctor:
		switch key {
		case "j", "down":
			m.doctorCursor++
		case "k", "up":
			m.doctorCursor--
		case "g":
			m.doctorCursor = 0
		case "G":
			m.doctorCursor = len(m.checks) - 1
		case "r":
			if !m.loadingDoctor {
				m.loadingDoctor = true
				return m, loadTUIDoctor()
			}
		}
		m.clampDoctorCursor()
	case tabHelp:
		switch key {
		case "j", "down":
			m.helpScroll++
		case "k", "up":
			m.helpScroll--
		case "g":
			m.helpScroll = 0
		case "G":
			m.helpScroll = len(tuiHelpLines())
		}
		m.clampHelpScroll()
	}
	return m, nil
}

func (m tuiModel) handleFilterKey(msg tea.KeyPressMsg, key string) (tea.Model, tea.Cmd) {
	switch key {
	case "enter":
		m.filterMode = false
		return m, nil
	case "esc":
		m.filterMode = false
		return m, nil
	case "up":
		m.cursor--
	case "down":
		m.cursor++
	case "backspace":
		if m.filter != "" {
			_, size := utf8.DecodeLastRuneInString(m.filter)
			m.filter = m.filter[:len(m.filter)-size]
			m.cursor = 0
		}
	default:
		if msg.Text != "" && !strings.ContainsAny(msg.Text, "\n\t\r") {
			m.filter += msg.Text
			m.cursor = 0
		}
	}
	m.clampCursor()
	return m, nil
}

func (m tuiModel) ensureTabLoaded() (tea.Model, tea.Cmd) {
	if m.tab == tabDoctor && !m.doctorLoaded && !m.loadingDoctor {
		m.loadingDoctor = true
		return m, loadTUIDoctor()
	}
	return m, nil
}

func (m *tuiModel) clampCursor() {
	n := len(m.filteredSecrets())
	if n == 0 {
		m.cursor = 0
		return
	}
	if m.cursor < 0 {
		m.cursor = 0
	}
	if m.cursor >= n {
		m.cursor = n - 1
	}
}

func (m *tuiModel) clampDoctorCursor() {
	n := len(m.checks)
	if n == 0 {
		m.doctorCursor = 0
		return
	}
	if m.doctorCursor < 0 {
		m.doctorCursor = 0
	}
	if m.doctorCursor >= n {
		m.doctorCursor = n - 1
	}
}

func (m *tuiModel) clampHelpScroll() {
	max := len(tuiHelpLines()) - m.helpViewportHeight()
	if max < 0 {
		max = 0
	}
	if m.helpScroll < 0 {
		m.helpScroll = 0
	}
	if m.helpScroll > max {
		m.helpScroll = max
	}
}

func (m tuiModel) filteredSecrets() []Item {
	q := strings.ToLower(strings.TrimSpace(m.filter))
	if q == "" {
		return m.items
	}
	out := make([]Item, 0, len(m.items))
	for _, it := range m.items {
		hay := strings.ToLower(strings.Join([]string{it.Service, it.Account, it.Label, it.Type, it.Provider}, " "))
		if strings.Contains(hay, q) {
			out = append(out, it)
		}
	}
	return out
}

// View is always the alternate-screen console; Bubble Tea restores the
// terminal on quit, including on error.
func (m tuiModel) View() tea.View {
	width, height := m.width, m.height
	if width <= 0 {
		width = 100
	}
	if height <= 0 {
		height = 30
	}
	v := tea.NewView(strings.Join(m.render(width, height), "\n"))
	v.AltScreen = true
	v.WindowTitle = "OmaSeal"
	if button := m.updateButton(); button != nil {
		v.MouseMode = tea.MouseModeCellMotion
		v.OnMouse = button.onMouse
	}
	return v
}

func (m tuiModel) render(width, height int) []string {
	if m.update.tag != "" && !m.filterMode {
		return m.updateReview(width, height)
	}
	header := m.headerLines(width)
	bodyHeight := height - len(header) - 4
	if bodyHeight < 1 {
		bodyHeight = 1
	}
	lines := make([]string, 0, height)
	lines = append(lines, header...)
	lines = append(lines, m.tabBar(width))
	lines = append(lines, m.summaryLine(width))
	var body []string
	switch m.tab {
	case tabSecrets:
		body = m.secretsBody(width, bodyHeight)
	case tabDoctor:
		body = m.doctorBody(width, bodyHeight)
	case tabHelp:
		body = m.helpBody(width, bodyHeight)
	}
	lines = append(lines, fitLines(body, bodyHeight)...)
	hint, status := m.footerLines(width)
	lines = append(lines, hint, status)
	return fitLines(lines, height)
}

func (m tuiModel) apply(st lipgloss.Style, s string) string {
	if !m.color {
		return s
	}
	return st.Render(s)
}

func (m tuiModel) headerLines(width int) []string {
	plain := "OmaSeal · keys for your agents, kept in your keyring"
	ver := fmt.Sprintf("%s · %s", version, target())
	if m.height < 14 {
		return []string{m.apply(tuiAccentStyle, truncatePlain(plain+"  "+ver, width))}
	}
	if width >= ui.HeroWidth()+2 && m.height >= 26 {
		art := ui.ArtLines()
		seal := ui.SealMarkLines()
		topPad := (len(seal) - len(art)) / 2
		lines := make([]string, 0, len(seal)+2)
		for i, markLine := range seal {
			line := m.apply(tuiAccentStyle, markLine)
			if j := i - topPad; j >= 0 && j < len(art) {
				runes := []rune(art[j])
				split := ui.WordmarkSealColumn
				if split > len(runes) {
					split = len(runes)
				}
				line += "   " + m.apply(tuiHeadStyle, string(runes[:split])) + m.apply(tuiAccentStyle, string(runes[split:]))
			}
			lines = append(lines, truncatePlain(line, width))
		}
		indent := strings.Repeat(" ", ui.SealMarkWidth()+3)
		lines = append(lines, m.apply(tuiDimStyle, truncatePlain(indent+"OmaSeal · keys for your agents, kept in your keyring", width)))
		lines = append(lines, m.apply(tuiDimStyle, truncatePlain(indent+ver, width)))
		return lines
	}
	if width >= 40 && m.height >= 18 {
		markLines := strings.Split(ui.CompactMark(), "\n")
		rightWidth := width - 7 - 3
		if rightWidth >= 12 {
			right := []string{
				"OmaSeal",
				"keys for your agents, kept in your keyring",
				ver,
				"",
				"",
			}
			lines := make([]string, len(markLines))
			for i := range markLines {
				rightText := truncatePlain(right[i], rightWidth)
				lines[i] = m.apply(tuiAccentStyle, markLines[i]) + "   " + m.apply(tuiDimStyle, rightText)
				if i == 0 {
					lines[i] = m.apply(tuiAccentStyle, markLines[i]) + "   " + m.apply(tuiAccentStyle, rightText)
				}
			}
			return lines
		}
	}
	return []string{
		m.apply(tuiAccentStyle, truncatePlain(plain, width)),
		m.apply(tuiDimStyle, truncatePlain(ver, width)),
	}
}

func (m tuiModel) tabBar(width int) string {
	labels := []string{"1 Secrets", "2 Doctor", "3 Help"}
	if m.color {
		segs := make([]string, len(labels))
		for i, label := range labels {
			if tuiTab(i) == m.tab {
				segs[i] = tuiSelectedStyle.Render(" " + label + " ")
				continue
			}
			segs[i] = tuiDimStyle.Render(" " + label + " ")
		}
		line := strings.Join(segs, " ")
		if lipgloss.Width(line) <= width {
			return line
		}
	}
	plain := make([]string, len(labels))
	for i, label := range labels {
		if tuiTab(i) == m.tab {
			plain[i] = "[" + label + "]"
		} else {
			plain[i] = " " + label + " "
		}
	}
	return m.apply(tuiHeadStyle, truncatePlain(strings.TrimSpace(strings.Join(plain, " ")), width))
}

func (m tuiModel) summaryLine(width int) string {
	visible := len(m.filteredSecrets())
	itemsPart := fmt.Sprintf("secrets: %d", len(m.items))
	if strings.TrimSpace(m.filter) != "" {
		itemsPart = fmt.Sprintf("secrets: %d/%d", visible, len(m.items))
	}
	flagged := 0
	for _, it := range m.items {
		if it.RotationFlagged {
			flagged++
		}
	}
	session := "off"
	if m.sessionActive {
		session = "unlocked until " + m.sessionUntil.Local().Format("15:04")
	}
	mode := m.agentMode
	if mode == "" {
		mode = "ask"
	}
	parts := []string{
		"session: " + session,
		"mode: " + mode,
		itemsPart,
		fmt.Sprintf("flagged: %d", flagged),
	}
	if m.loadingSecrets {
		parts = append(parts, "refreshing")
	}
	return m.apply(tuiDimStyle, truncatePlain(strings.Join(parts, " · "), width))
}

func (m tuiModel) footerLines(width int) (string, string) {
	hint := "tab switch · j/k move · / filter · r refresh · ? help · q quit"
	switch m.tab {
	case tabDoctor:
		hint = "tab switch · j/k move · r recheck · ? help · q quit"
	case tabHelp:
		hint = "tab switch · j/k scroll · 1 secrets · 2 doctor · q quit"
	}
	if m.filterMode {
		hint = "type to filter · enter keep · esc close · backspace delete"
	} else if m.update.status != "" {
		return m.updateFooter(width)
	}
	status := "metadata only — no secret values are loaded here"
	if m.sessionDetail != "" {
		status = "u unlock · s settings · p requests  |  " + m.sessionDetail
	}
	statusStyle := tuiDimStyle
	switch {
	case m.tab == tabSecrets && m.secretErr != "":
		status = "error: " + oneLine(m.secretErr)
		statusStyle = tuiErrStyle
	case m.loadingDoctor:
		status = "running health checks…"
	case m.loadingSecrets:
		status = "refreshing secret index…"
	}
	return m.checkHint(width, hint),
		m.apply(statusStyle, truncatePlain(status, width))
}

type tuiCol struct {
	title string
	width int
	right bool
}

func tuiSecretColumns(width int) []tuiCol {
	if width < 64 {
		return []tuiCol{{title: "SECRET / LABEL", width: maxInt(8, width-2)}}
	}
	svcW, acctW := 14, 14
	hitsW := 0
	if width >= 88 {
		svcW, acctW = 18, 18
	}
	if width >= 100 {
		hitsW = 5
	}
	labelW := width - (2 + svcW + 1 + acctW + 1)
	if hitsW > 0 {
		labelW -= hitsW + 1
	}
	cols := []tuiCol{
		{title: "SERVICE", width: svcW},
		{title: "ACCOUNT", width: acctW},
		{title: "LABEL / STATE", width: maxInt(8, labelW)},
	}
	if hitsW > 0 {
		cols = append(cols, tuiCol{title: "HITS", width: hitsW, right: true})
	}
	return cols
}

func tuiSecretCells(it Item, cols []tuiCol) []string {
	if len(cols) == 1 {
		plain := sanitizeField(it.Service + "/" + it.Account)
		if label := sanitizeField(itemLabelText(it)); label != "" {
			plain += "  " + label
		}
		return []string{plain}
	}
	label := sanitizeField(itemLabelText(it))
	if label == "" {
		label = "—"
	}
	cells := []string{sanitizeField(it.Service), sanitizeField(it.Account), label}
	if len(cols) > 3 {
		cells = append(cells, fmt.Sprintf("%d", it.AccessCount))
	}
	return cells
}

func tuiSecretRow(cols []tuiCol, prefix string, cells []string, width int) string {
	var b strings.Builder
	b.WriteString(prefix)
	for i, col := range cols {
		if i > 0 {
			b.WriteByte(' ')
		}
		cell := ""
		if i < len(cells) {
			cell = cells[i]
		}
		if col.right {
			b.WriteString(padLeft(truncatePlain(cell, col.width), col.width))
		} else {
			b.WriteString(padRight(truncatePlain(cell, col.width), col.width))
		}
	}
	return truncatePlain(b.String(), width)
}

func (m tuiModel) secretsBody(width, height int) []string {
	lines := make([]string, 0, height)
	switch {
	case m.filterMode:
		lines = append(lines, m.apply(tuiAccentStyle, truncatePlain("/ "+m.filter+"▌", width)))
	case strings.TrimSpace(m.filter) != "":
		lines = append(lines, m.apply(tuiDimStyle, truncatePlain("filter: "+m.filter+"   (/ edit · esc clear)", width)))
	default:
		lines = append(lines, m.apply(tuiDimStyle, truncatePlain("press / to filter by service, account, label, type or provider", width)))
	}

	cols := tuiSecretColumns(width)
	headers := make([]string, len(cols))
	for i, col := range cols {
		headers[i] = col.title
	}
	lines = append(lines, m.apply(tuiHeadStyle, tuiSecretRow(cols, "  ", headers, width)))

	items := m.filteredSecrets()
	cur := m.cursor
	if cur >= len(items) {
		cur = len(items) - 1
	}
	if cur < 0 {
		cur = 0
	}
	remaining := height - len(lines)
	if remaining < 1 {
		remaining = 1
	}
	detail := []string(nil)
	if height >= 9 && len(items) > 0 {
		candidate := m.secretDetailLines(items[cur], width)
		// Show the full detail pane only when it fits with two list rows.
		if len(candidate) <= height-len(lines)-2 {
			detail = candidate
			remaining -= len(detail)
		}
	}

	switch {
	case m.loadingSecrets && len(m.items) == 0:
		lines = append(lines, m.apply(tuiDimStyle, truncatePlain("  loading secret index…", width)))
	case m.secretErr != "" && len(m.items) == 0:
		lines = append(lines, m.apply(tuiErrStyle, truncatePlain("  "+oneLine(m.secretErr), width)))
	case len(m.items) == 0:
		lines = append(lines, m.apply(tuiDimStyle, truncatePlain("  no secrets stored", width)))
	case len(items) == 0:
		lines = append(lines, m.apply(tuiDimStyle, truncatePlain("  no secrets match "+m.filter, width)))
	default:
		start := 0
		if len(items) > remaining {
			start = cur - remaining/2
			if start < 0 {
				start = 0
			}
			if start > len(items)-remaining {
				start = len(items) - remaining
			}
		}
		end := start + remaining
		if end > len(items) {
			end = len(items)
		}
		for i := start; i < end; i++ {
			prefix := "  "
			if i == cur {
				prefix = "▸ "
			}
			row := tuiSecretRow(cols, prefix, tuiSecretCells(items[i], cols), width)
			if i == cur {
				row = padRight(row, width)
				lines = append(lines, m.apply(tuiSelectedStyle, row))
			} else {
				lines = append(lines, row)
			}
		}
	}
	// Keep the detail pane anchored to the bottom of the body.
	for len(lines) < height-len(detail) {
		lines = append(lines, "")
	}
	lines = append(lines, detail...)
	return fitLines(lines, height)
}

func (m tuiModel) secretDetailLines(it Item, width int) []string {
	sep := m.apply(tuiDimStyle, truncatePlain(strings.Repeat("─", width), width))
	title := sanitizeField(it.Service + "/" + it.Account)
	if label := sanitizeField(itemLabelText(it)); label != "" {
		title += " · " + label
	}
	typ := sanitizeField(it.Type)
	if typ == "" {
		typ = "—"
	}
	provider := sanitizeField(it.Provider)
	if provider == "" {
		provider = "—"
	}
	owned := "no"
	if it.Owned {
		owned = "yes"
	}
	ver := it.Version
	if ver < 1 {
		ver = 1
	}
	lastAccess := "never"
	if it.LastAccessed != nil {
		lastAccess = it.LastAccessed.Local().Format("2006-01-02 15:04")
	}
	lastTest := "none recorded"
	if it.LastTestVerdict != "" {
		lastTest = sanitizeField(it.LastTestVerdict)
		if it.LastTestReason != "" {
			lastTest += " (" + sanitizeField(it.LastTestReason) + ")"
		}
		if it.LastTestAt != nil {
			lastTest += " " + it.LastTestAt.Local().Format("2006-01-02")
		}
	}
	rotation := "clear"
	if it.RotationFlagged {
		rotation = "ROTATE"
		if it.RotationReason != "" {
			rotation += ": " + sanitizeField(it.RotationReason)
		}
	}
	paragraphs := []string{
		"selected: " + title,
		fmt.Sprintf("type: %s · provider: %s · version: %d · owned: %s", typ, provider, ver, owned),
		fmt.Sprintf("created: %s · updated: %s · hits: %d · last access: %s",
			tuiFormatTime(it.CreatedAt), tuiFormatTime(it.UpdatedAt), it.AccessCount, lastAccess),
		fmt.Sprintf("last test: %s · rotation: %s", lastTest, rotation),
	}
	out := []string{sep}
	for _, p := range paragraphs {
		for _, line := range wrapPlain(p, width-2) {
			out = append(out, truncatePlain("  "+line, width))
		}
	}
	return out
}

func tuiFormatTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func (m tuiModel) doctorBody(width, height int) []string {
	lines := make([]string, 0, height)
	if !m.doctorLoaded {
		if m.loadingDoctor {
			lines = append(lines, m.apply(tuiDimStyle, truncatePlain("  running health checks… (switch tabs while this finishes)", width)))
		} else {
			lines = append(lines, m.apply(tuiDimStyle, truncatePlain("  health checks have not run yet; press r to run them", width)))
		}
		return lines
	}
	okCount, warnCount, failCount := 0, 0, 0
	for _, c := range m.checks {
		switch {
		case c.ok:
			okCount++
		case c.optional:
			warnCount++
		default:
			failCount++
		}
	}
	summary := fmt.Sprintf("%d checks · %d ok · %d warnings · %d required failing", len(m.checks), okCount, warnCount, failCount)
	if m.loadingDoctor {
		summary += " · refreshing…"
	}
	lines = append(lines, m.apply(tuiDimStyle, truncatePlain(summary, width)))

	remaining := height - len(lines)
	if remaining < 1 {
		remaining = 1
	}
	detail := []string(nil)
	cur := m.doctorCursor
	if cur >= len(m.checks) {
		cur = len(m.checks) - 1
	}
	if cur < 0 {
		cur = 0
	}
	if height >= 9 && len(m.checks) > 0 {
		candidate := m.doctorDetailLines(m.checks[cur], width)
		// Show the full message only when it fits with two check rows.
		if len(candidate) <= height-len(lines)-2 {
			detail = candidate
			remaining -= len(detail)
		}
	}
	if len(m.checks) == 0 {
		lines = append(lines, m.apply(tuiDimStyle, truncatePlain("  no checks reported", width)))
	} else {
		nameW := 18
		if width < 60 {
			nameW = 12
		}
		if width < 44 {
			nameW = 10
		}
		msgW := width - (2 + 4 + 1 + nameW + 1)
		if msgW < 4 {
			msgW = 0
			nameW = maxInt(4, width-7)
		}
		start := 0
		if len(m.checks) > remaining {
			start = cur - remaining/2
			if start < 0 {
				start = 0
			}
			if start > len(m.checks)-remaining {
				start = len(m.checks) - remaining
			}
		}
		end := start + remaining
		if end > len(m.checks) {
			end = len(m.checks)
		}
		for i := start; i < end; i++ {
			c := m.checks[i]
			prefix := "  "
			if i == cur {
				prefix = "▸ "
			}
			status := tuiCheckWord(c)
			row := prefix + padRight(status, 4) + " " + padRight(truncatePlain(sanitizeField(c.name), nameW), nameW)
			if msgW > 0 {
				row += " " + padRight(truncatePlain(oneLine(c.message), msgW), msgW)
			}
			row = truncatePlain(row, width)
			if i == cur {
				row = padRight(row, width)
				lines = append(lines, m.apply(tuiSelectedStyle, row))
			} else {
				lines = append(lines, row)
			}
		}
	}
	for len(lines) < height-len(detail) {
		lines = append(lines, "")
	}
	lines = append(lines, detail...)
	return fitLines(lines, height)
}

func tuiCheckWord(c checkResult) string {
	switch {
	case c.ok:
		return "ok"
	case c.optional:
		return "warn"
	default:
		return "FAIL"
	}
}

func (m tuiModel) doctorDetailLines(c checkResult, width int) []string {
	sep := m.apply(tuiDimStyle, truncatePlain(strings.Repeat("─", width), width))
	kind := "required"
	if c.optional {
		kind = "optional"
	}
	out := []string{sep}
	text := fmt.Sprintf("%s (%s): %s", sanitizeField(c.name), kind, sanitizeField(oneLine(c.message)))
	for _, line := range wrapPlain(text, width-2) {
		out = append(out, truncatePlain("  "+line, width))
	}
	return out
}

func tuiHelpLines() []string {
	return []string{
		"Keyboard",
		"  1 / 2 / 3    jump to Secrets, Doctor, Help",
		"  tab          cycle tabs",
		"  j / k        move selection (g / G first / last)",
		"  /            filter the secret index",
		"  enter        keep filter and leave typing",
		"  esc          close filter input or clear the filter",
		"  r            refresh the current panel",
		"  c            check GitHub for updates",
		"  i            install shown release",
		"  esc          cancel update check",
		"  ?            open this help",
		"  q            quit",
		"",
		"Safety",
		"  Metadata only: this console never fetches or shows secret values.",
		"  Changes, unlocks, and policy edits stay in the CLI.",
		"",
		"Commands",
		"  omaseal doctor             full health report",
		"  omaseal doctor update      verify release pairing and availability",
		"  omaseal update             install a verified release",
		"  omaseal agent status       agent mode and session window",
		"  omaseal set / get / rm     manage secret values",
	}
}

func (m tuiModel) helpViewportHeight() int {
	height := m.height
	if height <= 0 {
		height = 30
	}
	width := m.width
	if width <= 0 {
		width = 100
	}
	h := height - len(m.headerLines(width)) - 4
	if h < 1 {
		h = 1
	}
	return h
}

func (m tuiModel) helpBody(width, height int) []string {
	all := tuiHelpLines()
	maxScroll := len(all) - height
	if maxScroll < 0 {
		maxScroll = 0
	}
	start := m.helpScroll
	if start > maxScroll {
		start = maxScroll
	}
	if start < 0 {
		start = 0
	}
	end := start + height
	if end > len(all) {
		end = len(all)
	}
	lines := make([]string, 0, height)
	for _, line := range all[start:end] {
		text := truncatePlain(line, width)
		if line != "" && !strings.HasPrefix(line, " ") {
			text = m.apply(tuiAccentStyle, text)
		}
		lines = append(lines, text)
	}
	return fitLines(lines, height)
}

func fitLines(lines []string, height int) []string {
	if height < 0 {
		height = 0
	}
	if len(lines) > height {
		return lines[:height]
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	return lines
}

func truncatePlain(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= width {
		return s
	}
	if width == 1 {
		return "…"
	}
	var b strings.Builder
	used := 0
	limit := width - 1
	for _, r := range s {
		rw := lipgloss.Width(string(r))
		if used+rw > limit {
			break
		}
		b.WriteRune(r)
		used += rw
	}
	return b.String() + "…"
}

func padRight(s string, width int) string {
	s = truncatePlain(s, width)
	if pad := width - lipgloss.Width(s); pad > 0 {
		return s + strings.Repeat(" ", pad)
	}
	return s
}

func padLeft(s string, width int) string {
	s = truncatePlain(s, width)
	if pad := width - lipgloss.Width(s); pad > 0 {
		return strings.Repeat(" ", pad) + s
	}
	return s
}

func wrapPlain(s string, width int) []string {
	if width <= 2 {
		return []string{truncatePlain(s, maxInt(1, width))}
	}
	if lipgloss.Width(s) <= width {
		return []string{s}
	}
	var out []string
	for _, paragraph := range strings.Split(s, "\n") {
		words := strings.Fields(paragraph)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		line := ""
		for _, word := range words {
			if line == "" {
				line = word
				continue
			}
			if lipgloss.Width(line+" "+word) <= width {
				line += " " + word
				continue
			}
			out = append(out, line)
			line = word
		}
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
