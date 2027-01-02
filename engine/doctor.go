package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/duketopceo/OmaSeal/engine/ui"
)

type checkResult struct {
	name    string
	ok      bool
	message string
	// optional checks degrade to a warning instead of failing the doctor run.
	optional bool
}

func handleDoctor() {
	for _, a := range os.Args[2:] {
		if a == "--json" {
			runDoctorJSON()
			return
		}
	}
	runDoctor()
}

func runDoctorJSON() {
	emitCheckJSON(doctorChecks(), "omaseal setup")
}

// emitCheckJSON renders check results in the shared ping/doctor JSON shape.
func emitCheckJSON(results []checkResult, help string) {
	checks, ok := toPingChecks(results)
	res := pingResult{
		Version: version,
		Commit:  commit,
		Target:  target(),
		Ok:      ok,
		Checks:  checks,
		Help:    help,
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "error marshaling check result:", err)
		os.Exit(1)
	}
	fmt.Println(string(b))
}

// doctorChecks runs every check concurrently — each is an independent probe
// and several spawn subprocesses with multi-second timeouts, so serial runs
// cost the sum of all timeouts instead of the slowest one.
func doctorChecks() []checkResult {
	checks := []func() checkResult{
		checkBinary,
		checkBackend,
		checkSessionEnv,
		checkSecretService,
		checkKeyringEncryption,
		checkFprintd,
		checkPresenceGate,
		checkOnePassword,
		checkBitwarden,
		checkGUIPrompt,
		checkPath,
		checkJev,
		checkAgentFit,
		checkLogChain,
		checkFilePerms,
		checkBackup,
		checkAPIKeyHealth,
		checkFeatures,
	}
	results := make([]checkResult, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = c()
		}()
	}
	wg.Wait()
	return results
}

// toPingChecks converts check results to the JSON shape and reports whether
// all required (non-optional) checks passed.
func toPingChecks(results []checkResult) ([]pingCheck, bool) {
	checks := make([]pingCheck, len(results))
	ok := true
	for i, r := range results {
		checks[i] = pingCheck{Name: r.name, Ok: r.ok, Optional: r.optional, Message: r.message}
		if !r.ok && !r.optional {
			ok = false
		}
	}
	return checks, ok
}

func printDoctorResults(results []checkResult) bool {
	if ui.Fancy(os.Stderr) {
		return doctorPanel(os.Stderr, results, ui.Width(os.Stderr), nil)
	}
	ok := true
	for _, r := range results {
		mark := "ok"
		if !r.ok {
			if r.optional {
				mark = "warn"
			} else {
				mark = "FAIL"
				ok = false
			}
		}
		fmt.Fprintf(os.Stderr, "%-18s %s\n", mark, r.name)
		if r.message != "" {
			for _, line := range strings.Split(r.message, "\n") {
				fmt.Fprintf(os.Stderr, "                   %s\n", line)
			}
		}
	}
	return ok
}

func doctorPanel(w io.Writer, results []checkResult, cols int, pause func(time.Duration)) bool {
	// Bound the presentation delay even when a check emits many hints.
	remaining := 1600 * time.Millisecond
	step := func(delay time.Duration) {
		if pause != nil && remaining > 0 {
			d := min(delay, remaining)
			pause(d)
			remaining -= d
		}
	}
	groups := [5][]checkResult{}
	passed := 0
	for _, r := range results {
		group := 4
		switch {
		case !r.ok && !r.optional:
			group = 0
		case !r.ok:
			group = 1
		default:
			passed++
			switch r.name {
			case "backend", "presence-gate", "gui-prompt", "keyring-encryption", "log-chain", "file-perms", "backup", "api-key health", "fprintd":
				group = 2
			case "agent-fit", "secret-service", "1password (op)", "bitwarden (bw)", "jev":
				group = 3
			}
		}
		groups[group] = append(groups[group], r)
	}
	summary := fmt.Sprintf("%d passed   %d optional   %d failed", passed, len(groups[1]), len(groups[0]))
	ui.Section(w, "Diagnostics", cols)
	fmt.Fprintln(w, ui.Wrap(summary, cols, 2))
	var notes []string
	for i, title := range []string{"Required failures", "Optional warnings", "Security", "Integrations", "System"} {
		if len(groups[i]) == 0 {
			continue
		}
		ui.Section(w, title, cols)
		for j, r := range groups[i] {
			if j == 0 {
				step(100 * time.Millisecond)
			} else {
				step(65 * time.Millisecond)
			}
			verdict := "ok"
			if i == 0 {
				verdict = "fail"
			} else if i == 1 {
				verdict = "warn"
			}
			lines := strings.Split(r.message, "\n")
			fmt.Fprintf(w, "  %s  %s", ui.VerdictGlyph(w, verdict), r.name)
			if cols >= 60 && len(r.name) <= 18 {
				msg := ui.Wrap(lines[0], cols, 25)
				fmt.Fprintln(w, strings.Repeat(" ", 20-len(r.name))+ui.Dim(w, strings.TrimPrefix(msg, strings.Repeat(" ", 25))))
			} else {
				fmt.Fprintln(w)
				if lines[0] != "" {
					fmt.Fprintln(w, ui.Dim(w, ui.Wrap(lines[0], cols, 5)))
				}
			}
			if len(lines) > 1 {
				detail := ui.Wrap(strings.Join(lines[1:], "\n"), cols, 5)
				if r.ok || r.optional {
					notes = append(notes, "  "+r.name+"\n"+detail)
				} else {
					fmt.Fprintln(w, detail)
				}
			}
		}
	}
	if len(notes) > 0 {
		ui.Section(w, "Details", cols)
		for _, note := range notes {
			for line := range strings.SplitSeq(note, "\n") {
				step(40 * time.Millisecond)
				fmt.Fprintln(w, ui.Dim(w, line))
			}
		}
	}
	return len(groups[0]) == 0
}

func runDoctor() {
	ui.Banner(os.Stderr, version, target())
	results := doctorChecks()
	var ok bool
	if ui.Fancy(os.Stderr) && ui.IsTTY(os.Stdout) && ui.IsTTY(os.Stdin) && os.Getenv("CI") == "" {
		ok = doctorPanel(os.Stderr, results, ui.Width(os.Stderr), time.Sleep)
	} else {
		ok = printDoctorResults(results)
	}
	if !ok {
		if ui.Fancy(os.Stderr) {
			fmt.Fprintln(os.Stderr)
			ui.Fail("some required checks failed")
			ui.Hint("run `omaseal doctor setup` for next steps")
		} else {
			fmt.Fprintln(os.Stderr, "\nSome required checks failed. Run `omaseal setup` for next steps.")
		}
		os.Exit(1)
	}
	if ui.Fancy(os.Stderr) {
		fmt.Fprintln(os.Stderr)
		ui.OK("all required checks passed — OmaSeal is ready to use")
		return
	}
	fmt.Fprintln(os.Stderr, "\nAll required checks passed. OmaSeal is ready to use.")
}

func checkBinary() checkResult {
	return checkResult{name: "binary", ok: true, message: versionInfo()}
}

func versionInfo() string {
	return fmt.Sprintf("omaseal %s (%s) %s", version, commit, target())
}

// checkBackend reports the configured backend and, for the native item
// store (native, keychain, or any replica), whether the store is
// initialized and a session window is live. Informational — an
// uninitialized native store degrades to a warning, not a doctor failure.
func checkBackend() checkResult {
	cfg, err := loadConfig()
	if err != nil {
		return checkResult{name: "backend", ok: false, optional: true,
			message: fmt.Sprintf("cannot read %s: %v", omasealConfigPath(), err)}
	}
	backend := cfg.Backend
	if backend == "" {
		backend = defaultBackend()
	}
	replica := replicaEnabled(cfg)
	// Replica always uses the native file store — report that, and
	// mention a Keychain (or other) config that was ignored.
	if replica || backend == "native" || backend == "keychain" {
		return checkNativeBackend(backend, replica)
	}
	return checkResult{name: "backend", ok: true, optional: true,
		message: "secretservice — gnome-keyring login collection"}
}

func checkNativeBackend(backend string, replica bool) checkResult {
	ns := newNativeStore()
	if _, err := ns.readIdentity(); err != nil {
		kind := "native"
		if !replica && backend == "keychain" {
			kind = "keychain"
		}
		msg := kind + " — not initialized (run `omaseal migrate` or `omaseal get` in a terminal)"
		if replica && backend == "keychain" {
			msg += "; config backend=keychain ignored"
		}
		return checkResult{name: "backend", ok: false, optional: true, message: msg}
	}
	var msg string
	switch {
	case replica:
		msg = "native — age-encrypted store, replica (read-only)"
		if backend == "keychain" {
			msg += "; config backend=keychain ignored"
		}
	case backend == "keychain":
		msg = "keychain — native store, age identity in login Keychain"
		if _, err := os.Stat(filepath.Join(ns.dir, nativeIdentityFile)); err == nil {
			msg += ", leftover identity.age on disk"
		}
	default:
		msg = "native — age-encrypted store"
	}
	if err := ns.loadExtra(); err != nil {
		msg += ", recipients unreadable"
	} else {
		if n := len(ns.committedRecipients()); n > 0 {
			msg += fmt.Sprintf(", %d extra recipient", n)
			if n != 1 {
				msg += "s"
			}
		}
		if err := warnRecipientDivergence(ns.committedRecipients()); err != nil {
			msg += ", config/snapshot recipients differ"
		}
	}
	raw, err := os.ReadFile(filepath.Join(ns.runtimeDir, nativeSessJSONFile))
	if err != nil {
		msg += ", locked"
	} else {
		var sess nativeSession
		switch {
		case json.Unmarshal(raw, &sess) != nil || time.Now().Unix() > sess.Expires:
			msg += ", session expired"
		case ns.loadSession() != nil:
			msg += ", locked"
		default:
			msg += ", session live"
		}
	}
	return checkResult{name: "backend", ok: true, optional: true, message: msg}
}

// usesNativeStore reports whether this instance stores items in the
// age-encrypted file store — including the Keychain identity variant
// and every replica (which forces the native file store).
func usesNativeStore(cfg omasealConfig) bool {
	if replicaEnabled(cfg) {
		return true
	}
	backend := cfg.Backend
	if backend == "" {
		backend = defaultBackend()
	}
	return backend == "native" || backend == "keychain"
}

func checkSecretService() checkResult {
	// On backend: native the daemon is optional infrastructure — needed only
	// for `omaseal migrate` and the secretservice rollback, not for reads.
	cfg, cfgErr := loadConfig()
	nativeBackend := cfgErr == nil && usesNativeStore(cfg)
	degraded := func(msg string) checkResult {
		return checkResult{name: "secret-service", ok: !nativeBackend, optional: nativeBackend,
			message: msg}
	}

	// OmaSeal itself may own the name — that's the provider working, not a
	// missing keyring. Check ownership before diagnosing gnome-keyring.
	if conn, err := svcConnect(""); err == nil {
		defer func() { _ = conn.Close() }()
		if ours, owner, _ := svcOwnerIsOurs(conn); ours {
			return checkResult{name: "secret-service", ok: true,
				message: "omaseal provider owns org.freedesktop.secrets (" + owner + ")"}
		}
	}

	if !commandExists("gnome-keyring-daemon") {
		if nativeBackend {
			return degraded("backend is native — gnome-keyring not needed (needed only for `omaseal migrate` / secretservice rollback)")
		}
		return checkResult{
			name: "secret-service",
			ok:   false,
			message: "`gnome-keyring-daemon` not found.\n" +
				"  - Install `gnome-keyring` and `libsecret` from your package manager.",
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "ps", "-e").Output()
	if err == nil && containsLine(string(out), "gnome-keyring-d") {
		return checkResult{name: "secret-service", ok: true, message: "gnome-keyring-daemon is running"}
	}

	if nativeBackend {
		return degraded("gnome-keyring-daemon not running — harmless on backend: native (needed only for `omaseal migrate` / secretservice rollback)")
	}
	return checkResult{
		name: "secret-service",
		ok:   false,
		message: "`gnome-keyring-daemon` is installed but not running.\n" +
			"  - On Omarchy, the keyring is normally started by the session.\n" +
			"  - Try `gnome-keyring-daemon --start --daemonize` or a shell restart.",
	}
}

func containsLine(text, needle string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, needle) {
			return true
		}
	}
	return false
}

// keyringsDir returns the directory holding gnome-keyring *.keyring files.
func keyringsDir() string {
	if xdg := svcXDGDir("XDG_DATA_HOME", ".local", "share"); xdg != "" {
		return filepath.Join(xdg, "keyrings")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "share", "keyrings")
}

// countPlainSecrets scans gnome-keyring .keyring content for `secret=` values
// stored as printable text. A password-protected keyring writes the secret as
// an encrypted binary blob; an empty-password keyring (common on autologin
// setups where no password reaches PAM) writes the literal secret value.
// Returns (plaintext count, total secrets seen).
func countPlainSecrets(data []byte) (plain, total int) {
	for _, line := range bytes.Split(data, []byte("\n")) {
		if !bytes.HasPrefix(line, []byte("secret=")) {
			continue
		}
		v := bytes.TrimSpace(line[len("secret="):])
		if len(v) == 0 {
			continue
		}
		total++
		if bytes.IndexFunc(v, func(r rune) bool { return r < 0x20 || r > 0x7e }) < 0 {
			plain++
		}
	}
	return plain, total
}

// checkKeyringEncryption verifies secrets are not stored plaintext on disk.
// OmaSeal enforces its manifest policy on the Secret Service API path; a
// plaintext keyring file bypasses that policy entirely for anyone who can
// read the file, so this surfaces as a loud warning even though functionally
// everything still works.
func checkKeyringEncryption() checkResult {
	dir := keyringsDir()
	if dir == "" {
		return checkResult{name: "keyring-encryption", ok: true, optional: true,
			message: "cannot determine keyring directory"}
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.keyring"))
	if err != nil || len(files) == 0 {
		return checkResult{name: "keyring-encryption", ok: true, optional: true,
			message: "no keyring files yet — nothing stored"}
	}
	var plain, total int
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		p, t := countPlainSecrets(data)
		plain += p
		total += t
	}
	if plain == 0 {
		return checkResult{name: "keyring-encryption", ok: true,
			message: "keyring secrets are encrypted at rest"}
	}
	return checkResult{
		name:     "keyring-encryption",
		ok:       false,
		optional: true,
		message: fmt.Sprintf("%d/%d stored secrets are PLAINTEXT on disk (%s)\n", plain, total, dir) +
			"  - The keyring has an empty password — common on autologin setups where no password reaches PAM.\n" +
			"  - Fix: `omaseal keyring migrate` (graphical session required — the daemon prompts for the new password).\n" +
			"  - Use your login password so PAM auto-unlocks; disable autologin or it will prompt once per session.\n" +
			"  - Note: full-disk encryption still protects the file when powered off; this gap is for local readers while running.",
	}
}

func checkFprintd() checkResult {
	if !commandExists("fprintd") {
		return checkResult{
			name:     "fprintd",
			ok:       false,
			optional: true,
			message: "`fprintd` is not installed.\n" +
				"  - `reveal` will fall through without a fingerprint gate.\n" +
				"  - Install and enable `fprintd` and run `fprintd-enroll` to enable biometric gating.",
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	if err := fprintdAvailable(ctx); err != nil {
		return checkResult{
			name:     "fprintd",
			ok:       false,
			optional: true,
			message: err.Error() + "\n" +
				"  - `reveal` will fall through without a fingerprint gate.\n" +
				"  - Start `fprintd.service`, run `fprintd-enroll`, and try again.",
		}
	}

	return checkResult{name: "fprintd", ok: true, message: "fprintd is available and has an enrolled device"}
}

// checkPresenceGate verifies that ask mode has a user-presence mechanism —
// what makes `omaseal agent unlock` a human-gated action rather than a
// self-serve one. It names the mechanism found, or warns with remediation.
func checkPresenceGate() checkResult {
	p := loadAgentPolicyOrDefault()
	if p.Mode != "ask" {
		return checkResult{name: "presence-gate", ok: true, message: fmt.Sprintf("agent mode is %s — presence gate not required", p.Mode)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if fprintdUsableFunc(ctx) {
		return checkResult{name: "presence-gate", ok: true, message: "fingerprint reader gates `omaseal agent unlock`"}
	}
	if graphicalSession() {
		if prompter, err := selectGUIPrompter(ctx); err == nil {
			return checkResult{name: "presence-gate", ok: true, message: fmt.Sprintf("GUI confirm (%s) gates `omaseal agent unlock`", prompter.name())}
		}
	}
	if p.AllowUngated {
		return checkResult{name: "presence-gate", ok: false, optional: true, message: "ask mode is running ungated (allow_ungated set).\n" +
			"  - `omaseal agent unlock` will not ask for user presence — any local process can open a session.\n" +
			"  - Re-gate with `omaseal agent mode ask`."}
	}
	return checkResult{name: "presence-gate", ok: false, optional: true, message: "no user-presence mechanism for `omaseal agent unlock` — unlock will fail closed.\n" +
		"  - Enroll a fingerprint (fprintd-enroll), or install pinentry/zenity for a GUI confirm dialog.\n" +
		"  - Headless machines: run `omaseal agent unlock` from an interactive session on the machine, or edit the agent policy file directly (`agent.json`) as the deliberate filesystem-level opt-out. `agent mode ask --ungated` does not work here: opting out of presence is itself a weakening change, so it goes through the same missing gate."}
}

func checkOnePassword() checkResult {
	if !commandExists("op") {
		return checkResult{
			name:     "1password (op)",
			ok:       false,
			optional: true,
			message: "`op` CLI not found.\n" +
				"  - Install the 1Password CLI and run `op signin` to enable `omaseal resolve` / `import 1password`.",
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "op", "vault", "list", "--format=json").Output()
	if err == nil && len(bytes.TrimSpace(out)) > 0 {
		return checkResult{name: "1password (op)", ok: true, message: "`op` CLI found and authenticated"}
	}

	return checkResult{
		name:     "1password (op)",
		ok:       false,
		optional: true,
		message: "`op` CLI is installed but not signed in.\n" +
			"  - Run `op signin` to enable `omaseal resolve` / `import 1password`.",
	}
}

func checkBitwarden() checkResult {
	if !commandExists("bw") {
		return checkResult{
			name:     "bitwarden (bw)",
			ok:       false,
			optional: true,
			message: "`bw` CLI not found.\n" +
				"  - Install the Bitwarden CLI and run `bw login` to enable `omaseal resolve` / `import bitwarden`.",
		}
	}
	if os.Getenv("BW_SESSION") != "" {
		return checkResult{name: "bitwarden (bw)", ok: true, message: "`bw` CLI found and BW_SESSION is set"}
	}
	return checkResult{
		name:     "bitwarden (bw)",
		ok:       false,
		optional: true,
		message: "`bw` CLI found but `BW_SESSION` is not set.\n" +
			"  - Run `bw login`, then use a command-scoped session:\n" +
			"    `BW_SESSION=\"$(bw unlock --raw)\" omaseal resolve <service> <account>` or `omaseal import bitwarden`.",
	}
}

// checkGUIPrompt reports the effective masked graphical prompter so a headless
// `omaseal resolve` has somewhere to ask. It is optional: no prompter only
// limits prompting, never the keyring itself.
func checkGUIPrompt() checkResult {
	if !graphicalSession() {
		return checkResult{
			name:     "gui-prompt",
			ok:       false,
			optional: true,
			message: "No graphical session (WAYLAND_DISPLAY/DISPLAY unset).\n" +
				"  - Headless `omaseal resolve` prompts need a TTY or a graphical session.",
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	p, err := selectGUIPrompter(ctx)
	if errors.Is(err, errGUIDisabled) {
		return checkResult{name: "gui-prompt", ok: true, optional: true, message: "disabled by OMASEAL_GUI_PROMPT=off"}
	}
	if err != nil {
		return checkResult{
			name:     "gui-prompt",
			ok:       false,
			optional: true,
			message: "No usable masked graphical prompter: " + err.Error() + "\n" +
				"  - Install `pinentry` with a GUI backend or `zenity` for headless `omaseal resolve` prompts.\n" +
				"  - `OMASEAL_GUI_PROMPT=pinentry|zenity|off` overrides prompter selection.",
		}
	}
	return checkResult{name: "gui-prompt", ok: true, optional: true, message: "graphical prompt via " + p.name()}
}

func checkPath() checkResult {
	self, err := os.Executable()
	if err != nil {
		return checkResult{name: "PATH", ok: false, message: "Cannot locate the running binary"}
	}
	dir := filepath.Dir(self)
	if dirOnPATH(dir) {
		return checkResult{name: "PATH", ok: true, message: fmt.Sprintf("`%s` is on PATH", dir)}
	}
	return checkResult{
		name:    "PATH",
		ok:      false,
		message: fmt.Sprintf("`%s` is not on your PATH.\n  - Add `export PATH=\"%s:$PATH\"` to your shell profile.", dir, dir),
	}
}

// checkAgentFit reports which known agent harnesses are installed and how
// deeply OmaSeal can integrate — informational, never fails.
func checkAgentFit() checkResult {
	names := detectedAgents()
	if len(names) == 0 {
		return checkResult{name: "agent-fit", ok: true, optional: true,
			message: "no known agent harnesses detected"}
	}
	var hints []string
	for _, n := range names {
		if s, ok := findAgentSpec(n); ok && s.fit != "" {
			hints = append(hints, fmt.Sprintf("%s: %s", n, s.fit))
		}
	}
	return checkResult{name: "agent-fit", ok: true, optional: true,
		message: fmt.Sprintf("detected: %s\n  - wire MCP: `omaseal mcp install-detected`\n  - %s\n  - details: docs/harness-fit.md",
			strings.Join(names, ", "), strings.Join(hints, "\n  - "))}
}

// checkLogChain verifies the audit log's hash chain — the forensic record
// behind `omaseal stats` and `logs`. A tamper verdict is a hard FAIL:
// integrity of the audit trail is exactly what doctor exists to assess.
func checkLogChain() checkResult {
	logPath := LogPath()
	rep, err := verifyLogChain(logPath, chainStatePath(logPath), "")
	if err != nil {
		return checkResult{name: "log-chain", ok: false,
			message: fmt.Sprintf("cannot verify log chain: %v", err)}
	}
	switch {
	case rep.ChainedLines == 0:
		return checkResult{name: "log-chain", ok: true, optional: true,
			message: "no chained log lines yet"}
	case rep.Tampered():
		var parts []string
		if rep.DivergenceLine != 0 {
			parts = append(parts, fmt.Sprintf("line %d: %s", rep.DivergenceLine, rep.DivergenceReason))
		}
		if rep.SidecarMismatch {
			parts = append(parts, "sidecar head disagrees with log tail")
		}
		return checkResult{name: "log-chain", ok: false,
			message: "log chain BROKEN — " + strings.Join(parts, "; ")}
	default:
		msg := fmt.Sprintf("verified — %d chained lines, head %s", rep.ChainedLines, rep.Head[:16])
		if rep.StartsMidChain {
			msg += " (starts mid-chain after a truncation)"
		}
		return checkResult{name: "log-chain", ok: true, message: msg}
	}
}

// checkFilePerms audits the security-relevant config/state files for
// group/other bits — writers use 0600, so drift means a manual copy or an
// older version created them loose. Warn (optional), not fail: the exposure
// is readability by other local users, not writability.
func checkFilePerms() checkResult {
	targets := []string{}
	if dir := omasealConfigDir(); dir != "" {
		targets = append(targets,
			filepath.Join(dir, "ai-manifest.txt"),
			filepath.Join(dir, "agent.json"),
			filepath.Join(dir, "config.json"),
			filepath.Join(dir, "anchors.log"))
	}
	if base := svcXDGDir("XDG_STATE_HOME", ".local", "state"); base != "" {
		targets = append(targets, filepath.Join(base, "omaseal", "omaseal.log"))
	}
	loose := loosePermFiles(targets)
	if len(loose) > 0 {
		return checkResult{name: "file-perms", ok: true, optional: true,
			message: "loose permissions (want 600): " + strings.Join(loose, ", ") +
				" — chmod 600 them; group/other can read your policy and access history"}
	}
	return checkResult{name: "file-perms", ok: true, message: "policy/config/log files are 0600"}
}

// checkBackup is optional — a missing backup recipient warns that a full
// encrypted copy has never been configured (the cloud-copy gap). A
// configured recipient is a pass. Staleness is not checked here: export
// times are in the backup's own manifest, not on disk.
func checkBackup() checkResult {
	recs := loadBackupRecipients()
	cfg, err := loadConfig()
	if err != nil || cfg.Backend != "native" {
		return checkResult{name: "backup", ok: true, optional: true,
			message: "skipped — secretservice backend (migrate to native for encrypted backup)"}
	}
	if len(recs) == 0 {
		return checkResult{name: "backup", ok: true, optional: true,
			message: "not configured — no offsite backup recipient " +
				"(run: omaseal backup set-recipient age1...; exports are age-encrypted)"}
	}
	p := backupConfigPath()
	if p == "" {
		return checkResult{name: "backup", ok: true, optional: true,
			message: fmt.Sprintf("configured (%d recipient(s) from env)", len(recs))}
	}
	// check the saved file reads back cleanly — a corrupt backup.json is a drift warning
	b, rerr := os.ReadFile(p)
	if rerr != nil {
		return checkResult{name: "backup", ok: true, optional: true,
			message: fmt.Sprintf("configured (%d recipient(s) via env, %s unreadable: %v)", len(recs), p, rerr)}
	}
	var cfg2 backupRecipientConfig
	if jerr := json.Unmarshal(b, &cfg2); jerr != nil {
		return checkResult{name: "backup", ok: true, optional: true,
			message: fmt.Sprintf("saved recipient config is corrupt: %v — re-run: omaseal backup set-recipient age1...", jerr)}
	}
	return checkResult{name: "backup", ok: true, message: fmt.Sprintf("configured (%d recipient(s)) — export with: omaseal backup export", len(recs))}
}

// loosePermFiles returns the basenames of existing files with group/other
// permission bits set. Absent files are skipped — nothing to protect yet.
func loosePermFiles(paths []string) []string {
	var loose []string
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if fi.Mode().Perm()&0077 != 0 {
			loose = append(loose, fmt.Sprintf("%s (%o)", filepath.Base(p), fi.Mode().Perm()))
		}
	}
	return loose
}

// dirOnPATH reports whether dir appears verbatim in PATH.
func dirOnPATH(dir string) bool {
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if p == dir {
			return true
		}
	}
	return false
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// checkAPIKeyHealth reports labeled API keys whose validation verdict is
// missing, stale, or invalid. It reads sidecar metadata only — no store
// decrypt and no provider egress — so a locked vault or offline machine can
// still surface keys that need attention. Optional so an overdue recheck
// warns without breaking the doctor exit status.
func checkAPIKeyHealth() checkResult {
	labels, err := loadLabels()
	if err != nil {
		return checkResult{name: "api-key health", ok: false, optional: true,
			message: fmt.Sprintf("cannot read labels sidecar: %v", err)}
	}
	results, err := loadTestResults()
	if err != nil {
		return checkResult{name: "api-key health", ok: false, optional: true,
			message: fmt.Sprintf("cannot read tests sidecar: %v", err)}
	}
	m, merr := LoadManifest()
	if merr != nil {
		return checkResult{name: "api-key health", ok: false, optional: true,
			message: fmt.Sprintf("cannot evaluate manifest: %v", merr)}
	}
	now := time.Now().UTC()
	var total, valid, invalid, couldNot, untested, stale int
	for key, lbl := range labels {
		if lbl.Type != "api-key" {
			continue
		}
		if _, ok := providerRegistry[lbl.Provider]; !ok {
			continue
		}
		if m != nil && manifestDeniesPayload(m, key) {
			continue
		}
		total++
		r, ok := results[key]
		if !ok || r.Verdict == "" {
			untested++
			continue
		}
		switch r.Verdict {
		case verdictValid:
			valid++
		case verdictInvalid:
			invalid++
		case verdictCouldNotTest:
			couldNot++
		}
		if testResultDue(&r, lbl.Provider, now) {
			stale++
		}
	}
	if total == 0 {
		return checkResult{name: "api-key health", ok: true, optional: true,
			message: "no labeled API keys — label one with `omaseal label <service> <account> --provider <provider>`"}
	}
	msg := fmt.Sprintf("%d labeled API key(s): %d valid, %d invalid, %d could_not_test, %d untested, %d stale",
		total, valid, invalid, couldNot, untested, stale)
	due := untested + stale
	if due > 0 || invalid > 0 {
		msg += " — run `omaseal test --all --stale` to recheck; replace invalid keys"
		return checkResult{name: "api-key health", ok: false, optional: true, message: msg}
	}
	msg += " — all current"
	return checkResult{name: "api-key health", ok: true, optional: true, message: msg}
}

// checkFeatures is one optional aggregate probe over the optional-feature
// catalog. A disabled feature is healthy; only a degraded configured feature
// warns, and this check never changes the required doctor verdict.
func checkFeatures() checkResult {
	ok := true
	var parts []string
	for _, f := range featureDefs() {
		s := f.Status(false)
		part := s.Name + "=" + s.State
		if s.State == "degraded" {
			ok = false
			part += " (" + s.Summary + ")"
		}
		parts = append(parts, part)
	}
	return checkResult{name: "features", ok: ok, optional: true, message: strings.Join(parts, "; ")}
}
