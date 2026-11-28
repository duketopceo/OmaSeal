package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// guiPromptTimeout bounds a graphical prompt when the caller's context has no
// deadline of its own.
const guiPromptTimeout = 5 * time.Minute

// maxAssuanData caps the secret bytes collected from a prompt's D lines.
const maxAssuanData = 1 << 20

var (
	// errPromptCancelled means the user dismissed or timed out the prompt.
	errPromptCancelled = errors.New("prompt cancelled")
	// errNoGUIPrompter means no usable masked graphical prompter was found.
	errNoGUIPrompter = errors.New("no usable graphical prompter")
	// errGUIDisabled means the user set OMASEAL_GUI_PROMPT=off.
	errGUIDisabled = errors.New("graphical prompting disabled by OMASEAL_GUI_PROMPT=off")
)

// graphicalSession reports whether a display server is reachable for prompts.
func graphicalSession() bool {
	return os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != ""
}

// guiPromptSecret asks for a secret in a masked graphical dialog. It only runs
// where a TTY prompt cannot, and returns errPromptCancelled or errNoGUIPrompter
// rather than ever treating a failed prompt as an empty secret. Probing and
// prompting share one process spawn per prompter.
func guiPromptSecret(ctx context.Context, service, account string) (string, error) {
	return guiPromptDesc(ctx, fmt.Sprintf("Enter secret for %s/%s (requested by %s)", service, account, requesterName()))
}

func prompterFor(kind string) guiPrompter {
	if kind == "pinentry" {
		return &pinentryPrompter{}
	}
	return &zenityPrompter{}
}

// requesterName identifies the process that invoked omaseal so the dialog
// shows who is asking. Falls back to a generic label when unreadable.
func requesterName() string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", os.Getppid()))
	name := strings.TrimSpace(string(b))
	if err != nil || name == "" || strings.IndexFunc(name, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) != -1 {
		return "a local process"
	}
	return name
}

// pangoEscape makes literal text safe for a zenity --text label, which is
// rendered as Pango markup.
func pangoEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// withPromptDeadline adds the default prompt deadline when the caller's
// context has none.
func withPromptDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, guiPromptTimeout)
}

// guiPromptDesc asks for masked text with a caller-provided description —
// used for prompts that are not "secret for <service>/<account>", like the
// native store passphrase. Same prompter order and cancel semantics as
// guiPromptSecret.
func guiPromptDesc(ctx context.Context, desc string) (string, error) {
	return guiPromptDialog(ctx, defaultPromptTitle, defaultPromptLabel, desc)
}

// Default dialog title and field label for callers that only supply a
// description.
const (
	defaultPromptTitle = "OmaSeal"
	defaultPromptLabel = "Secret:"
)

// passphrasePromptLabel is the field label for every native passphrase prompt.
const passphrasePromptLabel = "Passphrase:"

// guiPromptPassphrase asks for the native store passphrase; the title and
// label say it is an unlock.
func guiPromptPassphrase(ctx context.Context, desc string) (string, error) {
	return guiPromptDialog(ctx, "OmaSeal: unlock", passphrasePromptLabel, desc)
}

// guiPromptDialog is guiPromptDesc with an explicit window title and field
// label, so the dialog itself says what it asks for. Pinentry gets them as
// SETTITLE/SETPROMPT (assuan-escaped like the description); zenity as
// --title and the first line of --text (pango-escaped like the description).
func guiPromptDialog(ctx context.Context, title, label, desc string) (string, error) {
	order, err := guiPrompterOrder()
	if err != nil {
		return "", err
	}
	if len(order) == 0 {
		return "", errGUIDisabled
	}
	var lastErr error
	for _, kind := range order {
		secret, err := prompterFor(kind).promptDialog(ctx, title, label, desc)
		switch {
		case err == nil:
			return secret, nil
		case errors.Is(err, errPromptCancelled):
			return "", err
		default:
			lastErr = err
		}
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("%w (install pinentry with a GUI backend or zenity)", errNoGUIPrompter)
}

type guiPrompter interface {
	name() string
	// available probes real capability and caches what promptDialog() needs.
	available(ctx context.Context) bool
	// promptDialog prompts with a caller-provided title, field label and
	// description.
	promptDialog(ctx context.Context, title, label, desc string) (string, error)
	// confirm shows an Allow/Deny dialog. Returns nil when the user allows,
	// errPromptCancelled when the user denies, cancels, or lets it time out,
	// and any other error when the prompter itself is unusable.
	confirm(ctx context.Context, title, desc string) error
}

// guiPrompterOrder resolves OMASEAL_GUI_PROMPT into an exclusive prompter
// order: unset tries pinentry then zenity; a name selects only that prompter;
// "off" disables GUI prompting entirely.
func guiPrompterOrder() ([]string, error) {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("OMASEAL_GUI_PROMPT"))); v {
	case "off":
		return nil, nil
	case "":
		return []string{"pinentry", "zenity"}, nil
	case "pinentry", "zenity":
		return []string{v}, nil
	default:
		return nil, fmt.Errorf("OMASEAL_GUI_PROMPT=%q: want pinentry, zenity, or off", v)
	}
}

// selectGUIPrompter probes for the effective prompter without prompting — the
// doctor/status path. The prompt path itself uses guiPromptSecret.
func selectGUIPrompter(ctx context.Context) (guiPrompter, error) {
	order, err := guiPrompterOrder()
	if err != nil {
		return nil, err
	}
	if len(order) == 0 {
		return nil, errGUIDisabled
	}
	for _, kind := range order {
		p := prompterFor(kind)
		if p.available(ctx) {
			return p, nil
		}
	}
	return nil, fmt.Errorf("%w (install pinentry with a GUI backend or zenity)", errNoGUIPrompter)
}

// fixedPaths resolves prompter binaries from well-known absolute paths only.
// PATH is caller-controlled — a shadowed entry could serve a fake prompter
// that answers its own confirmation dialog.
func fixedPaths(name string) []string {
	var out []string
	seen := map[string]bool{}
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin"} {
		p := filepath.Join(dir, name)
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
			continue
		}
		real, err := filepath.EvalSymlinks(p) // /bin -> /usr/bin dedup
		if err != nil {
			real = p
		}
		if seen[real] {
			continue
		}
		seen[real] = true
		out = append(out, p)
	}
	return out
}

var (
	pinentryCandidatePaths = func() []string { return fixedPaths("pinentry") }
	zenityCandidatePaths   = func() []string { return fixedPaths("zenity") }
)

// --- pinentry (Assuan protocol) ---

// On Arch, /usr/bin/pinentry is a dispatcher that picks a backend at startup
// and can silently fall back to pinentry-curses, which dies on ioctl in exactly
// the headless contexts this feature serves. We probe the resolved flavor over
// Assuan (GETINFO flavor) and skip non-graphical backends.
type pinentryPrompter struct {
	path   string
	flavor string
}

func (p *pinentryPrompter) name() string {
	if p.flavor != "" {
		return "pinentry/" + p.flavor
	}
	return "pinentry"
}

func (p *pinentryPrompter) available(ctx context.Context) bool {
	for _, path := range pinentryCandidatePaths() {
		flavor, err := pinentryFlavor(ctx, path)
		if err != nil || isNonGUIFlavor(flavor) {
			continue
		}
		p.path, p.flavor = path, flavor
		return true
	}
	return false
}

func isNonGUIFlavor(flavor string) bool {
	switch flavor {
	case "curses", "tty", "emacs":
		return true // terminal/UI-in-process backends are not graphical prompts
	}
	return false
}

func (p *pinentryPrompter) promptDialog(ctx context.Context, title, label, desc string) (string, error) {
	paths := pinentryCandidatePaths()
	if p.path != "" {
		// The binary probed GUI-capable by available() goes first.
		paths = append([]string{p.path}, slices.DeleteFunc(slices.Clone(paths), func(s string) bool { return s == p.path })...)
	}
	var lastErr error
	for _, path := range paths {
		secret, err := promptPinentry(ctx, path, title, label, desc)
		switch {
		case err == nil:
			return secret, nil
		case errors.Is(err, errPromptCancelled):
			return "", err
		default:
			lastErr = err // candidate unusable — try the next
		}
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errNoGUIPrompter
}

// assuanError is an ERR reply from an Assuan server.
type assuanError struct {
	code string
	text string
}

func (e *assuanError) Error() string { return "assuan: " + e.code + " " + e.text }

// assuanLine is one line (or terminal read error) from the reader goroutine.
type assuanLine struct {
	text string
	err  error
}

// assuanConn is a minimal client for pinentry's Assuan line protocol over
// stdin/stdout. Lines are pumped by a reader goroutine so every read can
// select on the context — CommandContext kills the process on deadline, but a
// spawned child can hold the pipe open, so pipe EOF alone is not a deadline.
// Stderr is discarded and never surfaced — pinentry diagnostics must not leak
// into secret-handling paths.
type assuanConn struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	lines chan assuanLine
}

func dialAssuan(ctx context.Context, path string) (*assuanConn, error) {
	cmd := exec.CommandContext(ctx, path)
	detachPromptChild(cmd)
	cmd.WaitDelay = 3 * time.Second // bound Wait when a child holds pipes open
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &assuanConn{cmd: cmd, in: stdin, lines: make(chan assuanLine, 32)}
	go func() {
		r := bufio.NewReader(stdout)
		for {
			line, err := r.ReadString('\n')
			c.lines <- assuanLine{line, err}
			if err != nil {
				return
			}
		}
	}()
	if _, err := c.data(ctx); err != nil { // server greeting
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("%s greeting: %w", path, err)
	}
	return c, nil
}

func (c *assuanConn) command(line string) error {
	_, err := io.WriteString(c.in, line+"\n")
	return err
}

// data reads until a final OK or ERR, accumulating percent-decoded D-line
// payloads. S status lines and # comments are ignored.
func (c *assuanConn) data(ctx context.Context) ([]byte, error) {
	var buf []byte
	for {
		var line string
		select {
		case l := <-c.lines:
			if l.err != nil {
				return nil, l.err
			}
			line = strings.TrimRight(l.text, "\r\n")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		switch {
		case strings.HasPrefix(line, "OK"):
			return buf, nil
		case strings.HasPrefix(line, "ERR"):
			return nil, parseAssuanErr(line)
		case strings.HasPrefix(line, "D "):
			d, err := assuanUnescape(line[2:])
			if err != nil {
				return nil, err
			}
			buf = append(buf, d...)
			if len(buf) > maxAssuanData {
				return nil, errors.New("assuan: response too large")
			}
		}
	}
}

// close says BYE and reaps the process; a stuck server is killed after a short
// grace period so a wedged prompt cannot hang resolve.
func (c *assuanConn) close() {
	_ = c.command("BYE")
	_ = c.in.Close()
	done := make(chan error, 1)
	go func() { done <- c.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = c.cmd.Process.Kill()
		<-done
	}
}

func parseAssuanErr(line string) error {
	rest := strings.TrimPrefix(line, "ERR")
	rest = strings.TrimSpace(rest)
	code, text, _ := strings.Cut(rest, " ")
	return &assuanError{code: code, text: text}
}

func isAssuanCancel(err error) bool {
	var ae *assuanError
	if errors.As(err, &ae) {
		// 83886179 is GPG_ERR_CANCELED; match the word too for portability.
		return ae.code == "83886179" || strings.Contains(strings.ToLower(ae.text), "cancel")
	}
	return false
}

// assuanEscape percent-escapes bytes that could corrupt the line protocol.
// service/account values are caller-controlled, so anything outside printable
// ASCII (and % itself) is escaped.
func assuanEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == '%' || c == 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func assuanUnescape(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			out = append(out, s[i])
			continue
		}
		if i+2 >= len(s) {
			return nil, errors.New("assuan: truncated escape")
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return nil, fmt.Errorf("assuan: bad escape %q", s[i:i+3])
		}
		out = append(out, byte(v))
		i += 2
	}
	return out, nil
}

func connFlavor(ctx context.Context, conn *assuanConn) (string, error) {
	if err := conn.command("GETINFO flavor"); err != nil {
		return "", err
	}
	data, err := conn.data(ctx)
	if err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(string(data))), nil
}

func pinentryFlavor(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := dialAssuan(ctx, path)
	if err != nil {
		return "", err
	}
	defer conn.close()
	return connFlavor(ctx, conn)
}

func (p *pinentryPrompter) confirm(ctx context.Context, title, desc string) error {
	paths := pinentryCandidatePaths()
	if p.path != "" {
		paths = append([]string{p.path}, slices.DeleteFunc(slices.Clone(paths), func(s string) bool { return s == p.path })...)
	}
	var lastErr error
	for _, path := range paths {
		err := confirmPinentry(ctx, path, title, desc)
		switch {
		case err == nil || errors.Is(err, errPromptCancelled):
			return err
		default:
			lastErr = err // candidate unusable — try the next
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return errNoGUIPrompter
}

// confirmPinentry drives an Assuan CONFIRM exchange: SETDESC carries the
// question, CONFIRM returns OK on Allow and a cancel ERR on Deny/dismiss.
func confirmPinentry(ctx context.Context, path, title, desc string) error {
	ctx, cancel := withPromptDeadline(ctx)
	defer cancel()
	conn, err := dialAssuan(ctx, path)
	if err != nil {
		return err
	}
	defer conn.close()

	flavor, err := connFlavor(ctx, conn)
	if err != nil {
		return err
	}
	if isNonGUIFlavor(flavor) {
		return fmt.Errorf("%w: pinentry resolved to %s", errNoGUIPrompter, flavor)
	}

	for _, cmd := range []string{
		"SETTITLE " + assuanEscape(title),
		"SETDESC " + assuanEscape(desc),
		"SETOK Allow",
		"SETCANCEL Deny",
		fmt.Sprintf("SETTIMEOUT %d", int(guiPromptTimeout.Seconds())),
	} {
		if err := conn.command(cmd); err != nil {
			return err
		}
		if _, err := conn.data(ctx); err != nil {
			return err
		}
	}

	if err := conn.command("CONFIRM"); err != nil {
		return err
	}
	if _, err := conn.data(ctx); err != nil {
		if isAssuanCancel(err) || ctx.Err() != nil {
			return errPromptCancelled
		}
		return err
	}
	return nil
}

func promptPinentry(ctx context.Context, path, title, label, desc string) (string, error) {
	ctx, cancel := withPromptDeadline(ctx)
	defer cancel()
	conn, err := dialAssuan(ctx, path)
	if err != nil {
		return "", err
	}
	defer conn.close()

	// One conn carries probe and prompt: check the resolved backend flavor
	// before asking, so a curses/tty dispatcher never reaches GETPIN.
	flavor, err := connFlavor(ctx, conn)
	if err != nil {
		return "", err
	}
	if isNonGUIFlavor(flavor) {
		return "", fmt.Errorf("%w: pinentry resolved to %s", errNoGUIPrompter, flavor)
	}

	for _, cmd := range []string{
		"SETTITLE " + assuanEscape(title),
		"SETPROMPT " + assuanEscape(label),
		"SETDESC " + assuanEscape(desc),
		fmt.Sprintf("SETTIMEOUT %d", int(guiPromptTimeout.Seconds())),
	} {
		if err := conn.command(cmd); err != nil {
			return "", err
		}
		if _, err := conn.data(ctx); err != nil {
			return "", err
		}
	}

	if err := conn.command("GETPIN"); err != nil {
		return "", err
	}
	data, err := conn.data(ctx)
	if err != nil {
		if isAssuanCancel(err) {
			return "", errPromptCancelled
		}
		if ctx.Err() != nil {
			return "", errPromptCancelled
		}
		return "", err
	}
	if len(data) == 0 {
		return "", errPromptCancelled // OK pressed with an empty field
	}
	return string(data), nil
}

// --- zenity fallback ---

type zenityPrompter struct {
	path string
}

func (p *zenityPrompter) name() string { return "zenity" }

func (p *zenityPrompter) available(context.Context) bool {
	paths := zenityCandidatePaths()
	if len(paths) == 0 {
		return false
	}
	p.path = paths[0]
	return true
}

func (p *zenityPrompter) promptDialog(ctx context.Context, title, label, desc string) (string, error) {
	if p.path == "" {
		paths := zenityCandidatePaths()
		if len(paths) == 0 {
			return "", errNoGUIPrompter
		}
		p.path = paths[0]
	}
	return promptZenity(ctx, p.path, title, label, desc)
}

func (p *zenityPrompter) confirm(ctx context.Context, title, desc string) error {
	if p.path == "" {
		paths := zenityCandidatePaths()
		if len(paths) == 0 {
			return errNoGUIPrompter
		}
		p.path = paths[0]
	}
	return confirmZenity(ctx, p.path, title, desc)
}

// confirmZenity runs `zenity --question` with explicit Allow/Deny labels.
// Exit 0 is allow; cancel/deny/timeout map to errPromptCancelled.
func confirmZenity(ctx context.Context, path, title, desc string) error {
	ctx, cancel := withPromptDeadline(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, path,
		"--question",
		"--title="+title,
		"--text="+pangoEscape(desc),
		"--ok-label=Allow",
		"--cancel-label=Deny",
		fmt.Sprintf("--timeout=%d", int(guiPromptTimeout.Seconds())),
	)
	detachPromptChild(cmd)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if ctx.Err() != nil || (errors.As(err, &ee) && (ee.ExitCode() == 1 || ee.ExitCode() == 5)) {
			return errPromptCancelled
		}
		return fmt.Errorf("zenity: %w", err)
	}
	return nil
}

// zenityText puts the field label on the first line of the dialog text —
// zenity --password has no separate label — and pango-escapes both parts.
// The generic default label adds nothing, so it is left off.
func zenityText(label, desc string) string {
	if label == "" || label == defaultPromptLabel {
		return pangoEscape(desc)
	}
	return pangoEscape(label) + "\n" + pangoEscape(desc)
}

// promptZenity runs `zenity --password`: the dialog masks input and the secret
// returns on stdout. Stderr is discarded so dialog chatter cannot contaminate
// the secret or leak it.
func promptZenity(ctx context.Context, path, title, label, desc string) (string, error) {
	ctx, cancel := withPromptDeadline(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, path,
		"--password",
		"--title="+title,
		"--text="+zenityText(label, desc),
		fmt.Sprintf("--timeout=%d", int(guiPromptTimeout.Seconds())),
	)
	var out bytes.Buffer
	detachPromptChild(cmd)
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if ctx.Err() != nil || (errors.As(err, &ee) && (ee.ExitCode() == 1 || ee.ExitCode() == 5)) {
			return "", errPromptCancelled // cancel button or dialog timeout
		}
		return "", fmt.Errorf("zenity: %w", err)
	}
	secret := strings.TrimRight(out.String(), "\r\n")
	if secret == "" {
		return "", errPromptCancelled
	}
	return secret, nil
}
