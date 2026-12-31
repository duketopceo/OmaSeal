package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"charm.land/fang/v2"
	"github.com/duketopceo/OmaSeal/engine/ui"
	"golang.org/x/term"
)

const appName = "omaseal"

// logOpResult records a telemetry line when a store-facing operation fails —
// errors, keyring timeouts, and gate denials. Successes already leave stats
// lines; failures previously left no trace at all, which made wedged daemon
// hangs invisible until processes accumulated. `omaseal stats` aggregates
// these lines into the failure counters.
func logOpResult(op, target string, start time.Time, err error) {
	if err == nil {
		return
	}
	result := "error"
	if errors.Is(err, errKeyringTimeout) {
		result = "timeout"
	}
	WriteLog("op=%s target=\"%s\" dur=%dms result=%s code=%s", op, target,
		time.Since(start).Milliseconds(), result, codeFromError(err))
}

// invokedVerb is the first word the user typed, for the audit-log line.
var invokedVerb string

// legacyAliasGroups are spellings the legacy dispatcher treats as one handler.
var legacyAliasGroups = [][]string{
	{"del", "delete"},
	{"stats", "analytics"},
	{"manifest", "robots"},
	{"version", "--version", "-v"},
}

func sameHandler(a, b string) bool {
	if a == b {
		return a != ""
	}
	for _, g := range legacyAliasGroups {
		var ia, ib bool
		for _, v := range g {
			ia = ia || v == a
			ib = ib || v == b
		}
		if ia && ib {
			return true
		}
	}
	return false
}

func main() {
	SetLogOutput()
	// Before anything resolves a runtime dir or dials the bus: an SSH or
	// headless shell must see the same sessions the desktop unlocked.
	sessionEnv = recoverSessionEnv()
	if len(os.Args) == 1 && stdinIsTTY() && term.IsTerminal(int(os.Stdout.Fd())) {
		runLegacy([]string{"tui"})
		return
	}

	// `--version` / `-v` keep their exact historic output and exit path.
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "-v") {
		runLegacy([]string{os.Args[1]})
		return
	}

	if len(os.Args) >= 2 {
		invokedVerb = os.Args[1]
	}
	root := newRootCmd()
	// Fang installs its own help renderer at execution time.
	if len(os.Args) == 2 && wantsHelp(os.Args[1:]) {
		ui.Banner(root.OutOrStdout(), version, target())
	}
	err := fang.Execute(context.Background(), root,
		fang.WithVersion(version), fang.WithCommit(commit))
	if err != nil {
		os.Exit(1)
	}
}

// runLegacy is the pre-cobra dispatcher: argv (without the program name)
// selects a handler that reads os.Args itself. The cobra tree in cli.go ends
// here, so every command runs the code that always shipped.
func runLegacy(argv []string) {
	os.Args = append([]string{os.Args[0]}, argv...)

	// `provider` serves the Secret Service bus on the native store directly —
	// dispatch before selectStore so a corrupt config or a `secretservice`
	// backend can't kill the daemon or recurse into itself.
	if len(os.Args) >= 2 && os.Args[1] == "provider" {
		handleProvider()
		return
	}

	// Self-update must work even when the secret store is locked or its
	// config is unreadable, so it also runs before selectStore.
	if len(os.Args) >= 2 && (os.Args[1] == "update" || os.Args[1] == "upgrade") {
		handleUpdate()
		return
	}

	// Feature status/list read config and file metadata only. Dispatch before
	// backend selection so a corrupt or unavailable store cannot block help.
	// Handlers that need the main store select it lazily on demand.
	if len(os.Args) >= 2 && (os.Args[1] == "features" || os.Args[1] == "feature") {
		handleFeatures()
		return
	}

	if err := selectStore(); err != nil {
		fmt.Fprintln(os.Stderr, "omaseal:", err)
		os.Exit(1)
	}

	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	// The audit line names the verb as the caller typed it when that is an
	// old spelling of the same handler (`delete`, `analytics`, `robots`).
	logName := cmd
	if sameHandler(invokedVerb, cmd) {
		logName = invokedVerb
	}
	WriteLog("omaseal %s: command %s", version, logName)

	switch cmd {
	case "version", "--version", "-v":
		printVersion()
		return
	case "set":
		handleSet()
	case "ask-save":
		handleAskSave()
	case "get":
		handleGet()
	case "getver":
		handleGetVersion()
	case "history":
		handleHistory()
	case "reveal":
		handleReveal()
	case "del", "delete":
		handleDel()
	case "purge":
		handlePurge()
	case "flag":
		handleFlag()
	case "unflag":
		handleUnflag()
	case "label":
		handleLabel()
	case "test":
		handleTest()
	case "list":
		handleList()
	case "stats", "analytics":
		handleStats()
	case "manifest", "robots":
		handleManifest()
	case "resolve":
		handleResolve()
	case "run":
		handleRun()
	case "sudo":
		handleSudo()
	case "clipclear":
		handleClipclear()
	case "import":
		handleImport()
	case "mcp":
		if len(os.Args) >= 3 && os.Args[2] == "install" {
			handleMCPInstall()
		} else if len(os.Args) >= 3 && os.Args[2] == "install-all" {
			handleMCPInstallAll()
		} else if len(os.Args) >= 3 && os.Args[2] == "install-detected" {
			handleMCPInstallDetected()
		} else if len(os.Args) >= 3 && os.Args[2] == "status" {
			handleMCPStatus()
		} else {
			runMCP()
		}
	case "ipc":
		handleIPC()
	case "ping":
		handlePing()
	case "selftest":
		handleSelfTest()
	case "doctor":
		if len(os.Args) >= 3 && os.Args[2] == "update" {
			handleDoctorUpdate()
		} else {
			handleDoctor()
		}
	case "tui":
		handleTUI()
	case "keyring":
		runKeyring(os.Args[2:])
	case "migrate":
		handleMigrate(os.Args[2:])
	case "logs":
		handleLogs()
	case "backup":
		handleBackup()
	case "setup":
		runSetup()
	case "settings":
		if err := runWorkdaySettings(); err != nil {
			printError("", err)
			os.Exit(1)
		}
	case "requests":
		if requestPending() {
			fmt.Println("Shared agent session requested · approve on desktop or run omaseal agentunlock in a private terminal")
		} else {
			fmt.Println("No pending requests.")
		}
	case "herdr":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := runHerdr(ctx, os.Args[2:], os.Stdout)
		stop()
		if err != nil {
			printError("", err)
			os.Exit(1)
		}
	case "agent":
		handleAgent()
	case "jev":
		handleJev()
	case "recipients":
		handleRecipients()
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(1)
	}
}

func handleSet() {
	rest, lf, lerr := parseLabelFlags(os.Args[2:])
	if lerr != nil {
		fmt.Fprintln(os.Stderr, "error:", lerr)
		usage()
		os.Exit(1)
	}
	service, account, err := argCredentials(rest)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(1)
	}
	secret, err := readSecret()
	if err != nil {
		printError("reading secret: ", err)
		os.Exit(1)
	}
	if secret == "" {
		fmt.Fprintln(os.Stderr, "error: secret cannot be empty")
		os.Exit(1)
	}
	start := time.Now()
	err = Set(service, account, secret)
	logOpResult("set", service+"/"+account, start, err)
	if err != nil {
		printError("storing secret: ", err)
		os.Exit(1)
	}
	// Storing a new value completes the rotation — the stale flag would keep
	// warning every read surface about a credential that no longer exists.
	if err := UnflagRotation(service, account); err != nil {
		WriteLog("set %s/%s: flag clear failed: %v", service, account, err)
		fmt.Fprintf(os.Stderr, "warning: value stored but rotation flag still set: %v\n", err)
	}
	// A new value invalidates any cached verdict — `test` must re-egress
	// rather than serve a verdict for a credential that no longer exists.
	if err := clearTestResult(service, account); err != nil {
		WriteLog("set %s/%s: test clear failed: %v", service, account, err)
	}
	// Label passthrough (KTD8): --type/--provider/--cf-* write the item's
	// labels.json entry after the value lands, so a stored key is testable
	// in one invocation. Best-effort like the flag clear — the save stands.
	labelsOK := true
	if lf.any() {
		if lerr := labelsWriteForbidden(); lerr != nil {
			labelsOK = false
			WriteLog("set %s/%s: label write refused: %v", service, account, lerr)
			fmt.Fprintf(os.Stderr, "warning: value stored but label not written: %v\n", lerr)
		} else if lerr := applyLabelFlags(service, account, lf); lerr != nil {
			labelsOK = false
			WriteLog("set %s/%s: label write failed: %v", service, account, lerr)
			fmt.Fprintf(os.Stderr, "warning: value stored but label not written: %v\n", lerr)
		}
	}
	// Validate a labeled API key immediately after the new value lands.
	// A failed label write skips this so the test cannot run against the old
	// provider label. The notice goes to stderr: stdout stays the CLI's ok.
	if labelsOK {
		if res := autoTestAfterSave(service, account, "cli"); res != nil {
			fmt.Fprintln(os.Stderr, autoTestNotice(service, account, res))
		}
	}
	WriteLog("set %s/%s", service, account)
	ui.Done("ok", fmt.Sprintf("saved %s/%s", service, account))
}

func handleGet() {
	service, account, err := argCredentialsLoose(os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(1)
	}
	start := time.Now()
	secret, err := Get(service, account)
	if retryLockedRead(err) {
		secret, err = Get(service, account)
	}
	logOpResult("get", service+"/"+account, start, err)
	if err != nil {
		printError("retrieving secret: ", err)
		os.Exit(1)
	}
	WriteLog("get %s/%s caller=cli", service, account)
	warnIfFlagged(service, account)
	fmt.Print(secret)
}

// handleHistory prints an item's version history — metadata only, no
// values: `omaseal history <service> <account>`.
func handleHistory() {
	service, account, err := argCredentialsLoose(os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(1)
	}
	ns, err := requireNativeStore()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	vers, tomb, err := ns.Versions(service, account)
	logOpResult("history", service+"/"+account, time.Now(), err)
	if err != nil {
		printError("reading history: ", err)
		os.Exit(1)
	}
	if tomb {
		if len(vers) == 0 {
			fmt.Println("(deleted — history purged)")
		} else {
			fmt.Println("(deleted — history retained)")
		}
	}
	for _, v := range vers {
		marker := "  "
		if v.Active {
			marker = "* "
		}
		fmt.Printf("%sv%d  %s\n", marker, v.V, time.Unix(v.Created, 0).UTC().Format(time.RFC3339))
	}
}

// handleGetVersion prints a specific version's value — raw to stdout like
// `get`: `omaseal get --version N <service> <account>` (legacy: getver N).
func handleGetVersion() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "error: want <N> <service> <account>")
		usage()
		os.Exit(1)
	}
	n, err := strconv.Atoi(os.Args[2])
	if err != nil || n < 1 {
		fmt.Fprintln(os.Stderr, "error: version must be a positive integer")
		os.Exit(1)
	}
	service, account, err := argCredentialsLoose(os.Args[3:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(1)
	}
	ns, err := requireNativeStore()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	start := time.Now()
	secret, err := ns.GetVersion(service, account, n)
	logOpResult("getver", service+"/"+account, start, err)
	if err != nil {
		printError("retrieving version: ", err)
		os.Exit(1)
	}
	WriteLog("getver %s/%s v%d caller=cli", service, account, n)
	fmt.Print(secret)
}

// handleFlag marks a secret as needing rotation. The optional trailing
// argument is a free-text reason ("leaked into transcript", "file deleted")
// recorded with the flag — never a secret value.
func handleFlag() {
	var positionals []string
	for _, a := range os.Args[2:] {
		if strings.HasPrefix(a, "-") {
			fmt.Fprintln(os.Stderr, "error: unknown flag:", a)
			os.Exit(1)
		}
		positionals = append(positionals, a)
	}
	var credArgs []string
	reason := ""
	switch {
	case len(positionals) == 0:
		fmt.Fprintln(os.Stderr, "error: want <service> <account> [reason]")
		usage()
		os.Exit(1)
	case isOmaSealFamily(positionals[0]):
		credArgs = positionals[:1]
		reason = strings.Join(positionals[1:], " ")
	case len(positionals) >= 2:
		credArgs = positionals[:2]
		reason = strings.Join(positionals[2:], " ")
	default:
		fmt.Fprintln(os.Stderr, "error: want <service> <account> [reason]")
		usage()
		os.Exit(1)
	}
	service, account, err := argCredentialsLoose(credArgs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(1)
	}
	start := time.Now()
	err = FlagRotation(service, account, reason, "cli")
	logOpResult("flag", service+"/"+account, start, err)
	if err != nil {
		printError("flagging secret: ", err)
		os.Exit(1)
	}
	WriteLog("flag %s/%s", service, account)
	fmt.Println("ok")
}

// handleUnflag clears a rotation flag without storing a new value — for
// flags set in error, or ones the user cleared at the provider instead.
func handleUnflag() {
	service, account, err := argCredentialsLoose(os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(1)
	}
	start := time.Now()
	err = UnflagRotation(service, account)
	logOpResult("unflag", service+"/"+account, start, err)
	if err != nil {
		printError("unflagging secret: ", err)
		os.Exit(1)
	}
	WriteLog("unflag %s/%s", service, account)
	fmt.Println("ok")
}

// ── API-key labels + `omaseal test` (KTD8) -----------------------------------
//
// Labels are statKey-keyed metadata in labels.json — they name the item's
// type and provider so `test` knows which pinned endpoint to check. Verdicts
// land in tests.json. Both files use the updateFlags flock'd RMW discipline;
// the store itself is untouched by labeling.

// labelFlags carries the parsed --type/--provider/--cf-* options shared by
// `label`, `set` and `ask-save`.
type labelFlags struct {
	typeSet bool
	typeVal string
	provSet bool
	provVal string
	mailSet bool
	mailVal string
	cfSet   bool
	cfVal   string
}

func (f labelFlags) any() bool {
	return f.typeSet || f.provSet || f.mailSet || f.cfSet
}

// providerNames lists the pinned registry providers, sorted — for help and
// error text.
func providerNames() []string {
	names := make([]string, 0, len(providerRegistry))
	for n := range providerRegistry {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// validateProviderName rejects a value outside the pinned registry —
// callers print the error with their own prefix.
func validateProviderName(name string) error {
	if _, ok := providerRegistry[name]; !ok {
		return fmt.Errorf("unknown provider %q — known providers: %s", name, strings.Join(providerNames(), ", "))
	}
	return nil
}

// unknownFlag returns the first flag-shaped leftover argument, or "".
func unknownFlag(args []string) string {
	for _, a := range args {
		if a == "--" {
			break // everything after the terminator is positional
		}
		if strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

// parseLabelFlags pulls the label flags out of args. takeFlagValue treats a
// bare trailing --flag as present-but-empty, which here means "needs a value"
// rather than "clear the field".
func parseLabelFlags(args []string) (rest []string, lf labelFlags, err error) {
	rest = args
	if rest, lf.typeVal, lf.typeSet = takeFlagValue(rest, "--type"); lf.typeSet && lf.typeVal == "" {
		return nil, lf, errors.New("--type needs a value, e.g. --type api-key")
	}
	if rest, lf.provVal, lf.provSet = takeFlagValue(rest, "--provider"); lf.provSet {
		if lf.provVal == "" {
			return nil, lf, fmt.Errorf("--provider needs a value — known providers: %s", strings.Join(providerNames(), ", "))
		}
		if err := validateProviderName(lf.provVal); err != nil {
			return nil, lf, err
		}
	}
	if rest, lf.mailVal, lf.mailSet = takeFlagValue(rest, "--cf-email"); lf.mailSet && lf.mailVal == "" {
		return nil, lf, errors.New("--cf-email needs a value")
	}
	if rest, lf.cfVal, lf.cfSet = takeFlagValue(rest, "--cf-auth"); lf.cfSet {
		if lf.cfVal != cfAuthGlobal && lf.cfVal != cfAuthToken {
			return nil, lf, fmt.Errorf("--cf-auth must be %s or %s, got %q", cfAuthGlobal, cfAuthToken, lf.cfVal)
		}
	}
	return rest, lf, nil
}

// labelsWriteForbidden refuses sidecar writes on a read-only replica — the
// replica's store is a synced copy, and labels/tests.json are local metadata
// that never travels back, so writes belong on the primary (replica_readonly).
func labelsWriteForbidden() error {
	if ns, ok := currentStore.(*nativeStore); ok && ns.replica {
		return replicaError()
	}
	if replicaFromEnv() {
		return replicaError()
	}
	return nil
}

// applyLabelFlags merges the given flags into the item's labels.json entry —
// fields not passed keep their stored values. A provider implies type=api-key
// when no type is stored yet: provider is only meaningful for testable keys.
func applyLabelFlags(service, account string, lf labelFlags) error {
	if err := updateLabels(func(m map[string]ItemLabels) {
		l, _ := lookupStatEntry(m, service, account)
		if lf.typeSet {
			l.Type = lf.typeVal
		}
		if lf.provSet {
			l.setProvider(lf.provVal)
		}
		if lf.mailSet || lf.cfSet {
			if l.Attrs == nil {
				l.Attrs = map[string]string{}
			}
			if lf.mailSet {
				l.Attrs["cf_email"] = lf.mailVal
			}
			if lf.cfSet {
				l.Attrs["cf_auth"] = lf.cfVal
			}
		}
		setStatEntry(m, service, account, l)
	}); err != nil {
		return err
	}
	// A changed provider or auth attribute points `test` at different
	// request semantics — drop any verdict earned under the old form.
	if lf.provSet || lf.cfSet || lf.mailSet {
		if err := clearTestResult(service, account); err != nil {
			WriteLog("label %s/%s: test clear failed: %v", service, account, err)
		}
	}
	return nil
}

// labelLine renders an item's label record for `label` print mode and
// `--suggest` output — metadata only, never values.
func labelLine(service, account string, l *ItemLabels) string {
	if l == nil {
		return fmt.Sprintf("%s/%s: no labels", sanitizeField(service), sanitizeField(account))
	}
	var parts []string
	if l.Type != "" {
		parts = append(parts, "type="+sanitizeField(l.Type))
	}
	if l.Provider != "" {
		parts = append(parts, "provider="+sanitizeField(l.Provider))
	}
	attrs := make([]string, 0, len(l.Attrs))
	for k := range l.Attrs {
		attrs = append(attrs, k)
	}
	sort.Strings(attrs)
	for _, k := range attrs {
		parts = append(parts, k+"="+sanitizeField(l.Attrs[k]))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%s/%s: no labels", sanitizeField(service), sanitizeField(account))
	}
	return fmt.Sprintf("%s/%s: %s", sanitizeField(service), sanitizeField(account), strings.Join(parts, " "))
}

// handleLabel implements `omaseal label`:
//
//	label <svc> <acct>                          print current labels
//	label <svc> <acct> --type … --provider …    merge-write labels
//	label <svc> <acct> --clear                  remove the entry
//	label --suggest [--apply]                   propose providers by key prefix
//
// Usage errors exit 2; operational failures exit 1.
func handleLabel() {
	args := os.Args[2:]
	args, suggest := takeFlag(args, "--suggest")
	args, apply := takeFlag(args, "--apply")
	args, clear := takeFlag(args, "--clear")
	rest, lf, err := parseLabelFlags(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(2)
	}
	if bad := unknownFlag(rest); bad != "" {
		fmt.Fprintln(os.Stderr, "error: unknown flag:", bad)
		usage()
		os.Exit(2)
	}
	switch {
	case suggest:
		if len(rest) != 0 {
			fmt.Fprintln(os.Stderr, "error: --suggest takes no item arguments")
			usage()
			os.Exit(2)
		}
		if clear || lf.any() {
			fmt.Fprintln(os.Stderr, "error: --suggest cannot be combined with label flags or --clear")
			usage()
			os.Exit(2)
		}
		if code := runLabelSuggest(apply, os.Stdout); code != 0 {
			os.Exit(code)
		}
		return
	case apply:
		fmt.Fprintln(os.Stderr, "error: --apply only makes sense with --suggest")
		usage()
		os.Exit(2)
	}
	service, account, err := argCredentialsLoose(rest)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(2)
	}
	switch {
	case clear:
		if lf.any() {
			fmt.Fprintln(os.Stderr, "error: --clear cannot be combined with label flags")
			usage()
			os.Exit(2)
		}
		if err := labelsWriteForbidden(); err != nil {
			printError("clearing labels: ", err)
			os.Exit(1)
		}
		if err := updateLabels(func(m map[string]ItemLabels) {
			deleteStatEntry(m, service, account)
		}); err != nil {
			printError("clearing labels: ", err)
			os.Exit(1)
		}
		WriteLog("label clear %s/%s", service, account)
		ui.Done("ok", fmt.Sprintf("cleared labels on %s/%s", service, account))
	case lf.any():
		if err := labelsWriteForbidden(); err != nil {
			printError("labeling: ", err)
			os.Exit(1)
		}
		if err := applyLabelFlags(service, account, lf); err != nil {
			printError("labeling: ", err)
			os.Exit(1)
		}
		WriteLog("label %s/%s", service, account)
		ui.Done("ok", fmt.Sprintf("labeled %s/%s", service, account))
		fmt.Println(labelLine(service, account, LabelFor(service, account)))
	default:
		fmt.Println(labelLine(service, account, LabelFor(service, account)))
	}
}

// runLabelSuggest walks unlabeled items, reads each value locally, and
// proposes a provider from the registry's key-prefix allowlists. Values are
// never printed — proposals carry only the provider name. With apply, each
// proposal is written as {type: api-key, provider: p}. DENY items, already-
// labeled items and unreadable (e.g. locked-store) items are skipped with
// counts reported. Returns a process exit code.
func runLabelSuggest(apply bool, w io.Writer) int {
	if apply {
		if err := labelsWriteForbidden(); err != nil {
			printError("applying labels: ", err)
			return 1
		}
	}
	items, err := listItems("", "")
	if err != nil {
		printError("listing secrets: ", err)
		return 1
	}
	// The manifest fails closed here too: an unreadable manifest cannot
	// prove a DENY item is excluded, so the run stops rather than read and
	// label items a rule may protect.
	m, err := loadManifestClosed()
	if err != nil {
		printError("loading manifest: ", err)
		return 1
	}
	type proposal struct{ svc, acct, provider string }
	var props []proposal
	labeled, denied, unreadable := 0, 0, 0
	names := providerNames()
	for _, it := range items {
		if it.Provider != "" {
			labeled++
			continue
		}
		if manifestDenies(m, it.Service, it.Account) {
			denied++
			continue
		}
		val, gerr := storeGet(it.Service, it.Account)
		if gerr != nil {
			unreadable++
			continue
		}
		WriteLog("access %s caller=cli op=label_suggest", statKey(it.Service, it.Account))
		for _, name := range names {
			if providerRegistry[name].matchesPrefix(val) {
				props = append(props, proposal{it.Service, it.Account, name})
				break
			}
		}
	}
	for _, p := range props {
		fmt.Fprintf(w, "%s/%s → %s\n", sanitizeField(p.svc), sanitizeField(p.acct), p.provider)
	}
	if apply && len(props) > 0 {
		if err := updateLabels(func(m map[string]ItemLabels) {
			for _, p := range props {
				k := statKey(p.svc, p.acct)
				l := m[k]
				l.setProvider(p.provider)
				m[k] = l
			}
		}); err != nil {
			printError("writing labels: ", err)
			return 1
		}
		WriteLog("label suggest: applied %d labels", len(props))
	}
	var tail string
	if apply {
		tail = " applied."
	} else if len(props) > 0 {
		tail = " — run `omaseal label --suggest --apply` to write them."
	}
	fmt.Fprintf(w, "%d proposal(s); skipped: %d already-labeled, %d denied, %d unreadable.%s\n",
		len(props), labeled, denied, unreadable, tail)
	return 0
}

// ── `omaseal test` -------------------------------------------------------------

// testExitCode maps a verdict to the R4 exit contract: 0 valid, 1 invalid,
// 2 could-not-test. Operational errors (locked, unreachable) are also 2 —
// the item could not be tested.
func testExitCode(verdict string) int {
	switch verdict {
	case verdictValid:
		return 0
	case verdictInvalid:
		return 1
	default:
		return 2
	}
}

// testVerdictLine is the R14 verdict object plus the refusal fields a
// caller needs to distinguish locked from unreachable.
type testVerdictLine struct {
	TestResult
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

// testVerdictJSON emits exactly the R14 verdict object as one JSON line
// ({verdict, provider, reason_class, retry_after_ms, tested_at, cached} plus
// flagged/key_expiry when present) — the contract the panel's row action
// parses. On a refusal or store error the line gains code/error so the
// caller can still distinguish locked from unreachable.
func testVerdictJSON(w io.Writer, res TestResult, err error) {
	out := testVerdictLine{TestResult: res}
	if err != nil {
		if out.Verdict == "" {
			out.Verdict = verdictCouldNotTest
		}
		out.Code = codeFromError(err)
		out.Error = err.Error()
	}
	b, _ := json.Marshal(out)
	fmt.Fprintln(w, string(b))
}

// formatVerdictLine renders the plain-text per-item verdict — verdict,
// provider, reason, markers; never the key.
func formatVerdictLine(service, account string, res TestResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s/%s %s", sanitizeField(service), sanitizeField(account), res.Verdict)
	if res.Provider != "" {
		fmt.Fprintf(&b, " (%s", sanitizeField(res.Provider))
		if res.ReasonClass != "" {
			fmt.Fprintf(&b, ", %s", res.ReasonClass)
		}
		b.WriteString(")")
	} else if res.ReasonClass != "" {
		fmt.Fprintf(&b, " (%s)", res.ReasonClass)
	}
	if res.RetryAfterMS > 0 {
		fmt.Fprintf(&b, " retry in %ds", (res.RetryAfterMS+999)/1000)
	}
	if res.KeyExpiry != nil {
		fmt.Fprintf(&b, " key expires %s", res.KeyExpiry.Format("2006-01-02"))
	}
	if res.Cached {
		b.WriteString(" [cached]")
	}
	if res.Stale {
		b.WriteString(" [STALE]")
	}
	if res.Flagged {
		b.WriteString(" [ROTATE]")
	}
	return b.String()
}

// runTestOne tests a single item and prints the verdict; returns the exit
// code. Manifest DENY refuses here too (KTD4): a verdict still leaks key
// existence and validity to a caller who cannot read the secret.
func runTestOne(w io.Writer, service, account string, jsonOut bool) int {
	m, err := loadManifestClosed()
	if err != nil {
		if jsonOut {
			testVerdictJSON(w, TestResult{Verdict: verdictCouldNotTest, TestedAt: time.Now().UTC()}, err)
		}
		printError("testing: ", err)
		return 2
	}
	if manifestDenies(m, service, account) {
		err := newError("manifest_denied", "the AI manifest denies this item",
			fmt.Errorf("AI manifest denies testing %s/%s", service, account))
		if jsonOut {
			testVerdictJSON(w, TestResult{Verdict: verdictCouldNotTest, TestedAt: time.Now().UTC()}, err)
		} else {
			printError("testing: ", err)
		}
		return 2
	}
	res, err := TestSecret(service, account, "cli")
	if err != nil {
		if jsonOut {
			testVerdictJSON(w, res, err)
		} else {
			printError("testing: ", err)
		}
		return 2
	}
	if jsonOut {
		testVerdictJSON(w, res, nil)
	} else {
		fmt.Fprintln(w, formatVerdictLine(service, account, res))
	}
	return testExitCode(res.Verdict)
}

// testBulkConcurrency bounds the --all worker pool (KTD5). The shared
// paceProvider clock inside the tester does the real pacing — this caps
// parallelism only.
const testBulkConcurrency = 4

// testProgress is one NDJSON progress line on `test --all --json`: the
// counters plus the flattened verdict object.
type testProgress struct {
	Type    string `json:"type"` // "progress"
	Service string `json:"service"`
	Account string `json:"account"`
	N       int    `json:"n"`
	Of      int    `json:"of"`
	TestResult
}

// testAllSummary is the final NDJSON line on `test --all --json`
// ({completed,total,interrupted,counts_by_verdict} per KTD9).
type testAllSummary struct {
	Type            string         `json:"type"` // "summary"
	Completed       int            `json:"completed"`
	Total           int            `json:"total"`
	Interrupted     bool           `json:"interrupted"`
	Stale           bool           `json:"stale,omitempty"` // ran with --stale
	CountsByVerdict map[string]int `json:"counts_by_verdict"`
}

func emitTestAllSummary(w io.Writer, s testAllSummary) {
	b, _ := json.Marshal(s)
	fmt.Fprintln(w, string(b))
}

// watchTestInterrupt turns the first termination signal into a graceful
// bulk-test interrupt, then force-exits on the second so a worker stalled in
// egress cannot make `test --all` unkillable. It returns when done is closed.
func watchTestInterrupt(sig <-chan os.Signal, interrupted *atomic.Bool, done <-chan struct{}, exit func(int)) {
	select {
	case <-sig:
		interrupted.Store(true)
	case <-done:
		return
	}
	select {
	case <-sig:
		exit(130)
	case <-done:
	}
}

// enumerateTestable filters enriched items down to testable api-key rows:
// labels.json type=api-key plus a registry-known provider, optionally
// narrowed to providerFilter, with manifest-DENY items excluded entirely —
// a bulk sweep must not even count a denied item's existence (R11). Output
// is sorted by statKey for a deterministic run order. Shared by the CLI
// bulk run and omaseal_test_all so the DENY exclusion is identical.
func enumerateTestable(items []Item, m *Manifest, providerFilter string) []Item {
	var cands []Item
	for _, it := range items {
		if it.Type != "api-key" {
			continue
		}
		if _, ok := providerRegistry[it.Provider]; !ok {
			continue
		}
		if providerFilter != "" && it.Provider != providerFilter {
			continue
		}
		if manifestDenies(m, it.Service, it.Account) {
			continue
		}
		cands = append(cands, it)
	}
	sort.Slice(cands, func(i, j int) bool {
		return statKeyLess(cands[i], cands[j])
	})
	return cands
}

// runTestBatch executes TestSecret over cands under the bounded semaphore
// (testBulkConcurrency caps parallelism; the tester's shared paceProvider
// clock does the real spacing). Per-item verdicts persist inside TestSecret
// as they complete and are reported through onResult. A per-item error —
// e.g. the unlock window lapsing mid-run — stops scheduling, arms
// *interrupted, and lets in-flight workers finish (KTD5); the first error
// is returned so callers can surface its code when nothing completed.
// *interrupted may also be armed by the caller (e.g. SIGINT) to halt a run.
// A mid-run DENY skips only that item — it arms *interrupted after the
// sweep so callers report partial work, without halting scheduling.
func runTestBatch(cands []Item, caller string, interrupted *atomic.Bool, onResult func(Item, TestResult)) error {
	if len(cands) == 0 {
		return nil
	}
	type outcome struct {
		it  Item
		res TestResult
	}
	resCh := make(chan outcome, len(cands))
	var wg sync.WaitGroup
	workers := testBulkConcurrency
	if len(cands) < workers {
		workers = len(cands)
	}
	work := make(chan Item)
	var firstErr error
	var errOnce sync.Once
	// DENY skips count the sweep as interrupted without touching the
	// scheduling gate — arming *interrupted mid-run would also stop the
	// producer, turning a per-item skip into a sweep abort.
	var sawDeny atomic.Bool
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range work {
				if interrupted.Load() {
					continue
				}
				// Policy is revalidated per item: DENY added after
				// enumeration must stop not-yet-started work, and an
				// unreadable manifest cannot prove the item is allowed.
				m, merr := LoadManifest()
				if merr != nil {
					lerr := newError("manifest_error", "omaseal doctor",
						fmt.Errorf("cannot load manifest: %w", merr))
					errOnce.Do(func() { firstErr = lerr })
					interrupted.Store(true)
					continue
				}
				if manifestDenies(m, it.Service, it.Account) {
					sawDeny.Store(true)
					continue
				}
				// Fresh meta per item: a label edit or value write
				// mid-run clears/replaces sidecar state, and the
				// start-of-run snapshot would test or serve stale data.
				res, err := testSecretMeta(it.Service, it.Account, caller, loadTestMeta())
				if err != nil {
					// Mid-run lock / unreachable session: stop scheduling,
					// let in-flight work finish, report interrupted (KTD5).
					WriteLog("test-all %s/%s caller=%s: %v", it.Service, it.Account, caller, err)
					errOnce.Do(func() { firstErr = err })
					interrupted.Store(true)
					continue
				}
				resCh <- outcome{it, res}
			}
		}()
	}
	go func() {
		defer close(work)
		for _, it := range cands {
			if interrupted.Load() {
				return
			}
			work <- it
		}
	}()
	go func() {
		wg.Wait()
		close(resCh)
	}()
	for out := range resCh {
		onResult(out.it, out.res)
	}
	if sawDeny.Load() {
		interrupted.Store(true)
	}
	return firstErr
}

// runTestAll enumerates labeled, testable items (type=api-key + a known
// provider), drops manifest-DENY items entirely, and tests the rest through
// a bounded worker pool — per-item verdicts persist as they complete
// (TestSecret owns persistence + pacing + the freshness TTL that makes a
// re-run resume). Returns the R4 exit code: any could_not_test → 2, else
// any invalid → 1, else 0.
func runTestAll(w io.Writer, providerFilter string, limit int, jsonOut bool) int {
	return runTestAllFiltered(w, providerFilter, limit, jsonOut, false)
}

// runTestAllFiltered is runTestAll with the optional stale-only selection.
// Plain --all keeps its original behavior; --all --stale narrows candidates
// before applying --limit so a limit counts due keys, not fresh ones.
func runTestAllFiltered(w io.Writer, providerFilter string, limit int, jsonOut, staleOnly bool) int {
	fail := func(err error) int {
		printError("testing: ", err)
		if jsonOut {
			emitTestAllSummary(w, testAllSummary{
				Type:            "summary",
				Interrupted:     true,
				Stale:           staleOnly,
				CountsByVerdict: map[string]int{},
			})
		}
		return 2
	}
	items, err := listItems("", "")
	if err != nil {
		return fail(err)
	}
	m, err := loadManifestClosed()
	if err != nil {
		return fail(err)
	}
	cands := enumerateTestable(items, m, providerFilter)
	enumerated := len(cands)
	if staleOnly {
		cands = filterStaleTestable(cands)
	}
	if limit > 0 && len(cands) > limit {
		cands = cands[:limit]
	}
	total := len(cands)
	if total == 0 {
		if jsonOut {
			emitTestAllSummary(w, testAllSummary{
				Type:            "summary",
				Total:           0,
				Stale:           staleOnly,
				CountsByVerdict: map[string]int{},
			})
		} else if staleOnly && enumerated > 0 {
			fmt.Fprintln(w, "no stale or untested keys")
		} else {
			fmt.Fprintln(w, "no testable keys — label items with `omaseal label` first")
		}
		return 0
	}

	var interrupted atomic.Bool
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	defer func() {
		signal.Stop(sig)
		close(done)
	}()
	go watchTestInterrupt(sig, &interrupted, done, os.Exit)

	counts := map[string]int{}
	completed := 0
	berr := runTestBatch(cands, "cli", &interrupted, func(it Item, res TestResult) {
		completed++
		counts[res.Verdict]++
		if jsonOut {
			b, _ := json.Marshal(testProgress{
				Type:       "progress",
				Service:    it.Service,
				Account:    it.Account,
				N:          completed,
				Of:         total,
				TestResult: res,
			})
			fmt.Fprintln(w, string(b))
		} else {
			fmt.Fprintf(w, "%d/%d %s\n", completed, total, formatVerdictLine(it.Service, it.Account, res))
		}
	})
	if berr != nil {
		// stdout stays machine-readable for --json; the cause goes to stderr.
		printError("testing: ", berr)
		interrupted.Store(true)
	}
	wasInterrupted := interrupted.Load()
	if jsonOut {
		emitTestAllSummary(w, testAllSummary{
			Type:            "summary",
			Completed:       completed,
			Total:           total,
			Interrupted:     wasInterrupted,
			Stale:           staleOnly,
			CountsByVerdict: counts,
		})
	} else {
		line := fmt.Sprintf("tested %d of %d — valid: %d, invalid: %d, could_not_test: %d",
			completed, total, counts[verdictValid], counts[verdictInvalid], counts[verdictCouldNotTest])
		if wasInterrupted {
			line += " (interrupted)"
		}
		fmt.Fprintln(w, line)
	}
	// R4 precedence: an unfinished run or any could_not_test → 2; any
	// invalid → 1; all-valid → 0.
	if wasInterrupted || counts[verdictCouldNotTest] > 0 {
		return 2
	}
	if counts[verdictInvalid] > 0 {
		return 1
	}
	return 0
}

// handleTest implements `omaseal test` (single) and `omaseal test --all`
// (bulk). Usage errors and could-not-test outcomes exit 2, invalid exits 1.
func handleTest() {
	args := os.Args[2:]
	args, all := takeFlag(args, "--all")
	args, staleOnly := takeFlag(args, "--stale")
	args, jsonOut := takeFlag(args, "--json")
	rest, prov, provSet := takeFlagValue(args, "--provider")
	rest, limitStr, limitSet := takeFlagValue(rest, "--limit")
	if bad := unknownFlag(rest); bad != "" {
		fmt.Fprintln(os.Stderr, "error: unknown flag:", bad)
		usage()
		os.Exit(2)
	}
	if staleOnly && !all {
		fmt.Fprintln(os.Stderr, "error: --stale only applies to --all")
		usage()
		os.Exit(2)
	}
	if all {
		if len(rest) != 0 {
			fmt.Fprintln(os.Stderr, "error: --all takes no item arguments")
			usage()
			os.Exit(2)
		}
		if provSet && prov == "" {
			fmt.Fprintln(os.Stderr, "error: --provider needs a value — known providers:", strings.Join(providerNames(), ", "))
			os.Exit(2)
		}
		if provSet {
			if _, ok := providerRegistry[prov]; !ok {
				fmt.Fprintf(os.Stderr, "error: unknown provider %q — known providers: %s\n", prov, strings.Join(providerNames(), ", "))
				os.Exit(2)
			}
		}
		limit := 0
		if limitSet {
			n, err := strconv.Atoi(limitStr)
			if err != nil || n < 1 {
				fmt.Fprintln(os.Stderr, "error: --limit must be a positive integer")
				os.Exit(2)
			}
			limit = n
		}
		if code := runTestAllFiltered(os.Stdout, prov, limit, jsonOut, staleOnly); code != 0 {
			os.Exit(code)
		}
		return
	}
	if provSet || limitSet {
		fmt.Fprintln(os.Stderr, "error: --provider and --limit only apply to --all")
		usage()
		os.Exit(2)
	}
	service, account, err := argCredentialsLoose(rest)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(2)
	}
	if code := runTestOne(os.Stdout, service, account, jsonOut); code != 0 {
		os.Exit(code)
	}
}

// clearItemMeta drops the item's labels.json/tests.json entries so a deleted
// or purged secret's stale labels never enumerate in `omaseal test --all`.
// Best-effort: the delete already succeeded, so failures log and move on.
func clearItemMeta(service, account string) {
	if err := updateLabels(func(m map[string]ItemLabels) {
		deleteStatEntry(m, service, account)
	}); err != nil {
		WriteLog("del %s/%s: labels clear failed: %v", service, account, err)
	}
	if err := clearTestResult(service, account); err != nil {
		WriteLog("del %s/%s: tests clear failed: %v", service, account, err)
	}
}

func handleDel() {
	service, account, err := argCredentialsLoose(os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(1)
	}
	start := time.Now()
	err = Delete(service, account)
	logOpResult("del", service+"/"+account, start, err)
	if err != nil {
		printError("deleting secret: ", err)
		os.Exit(1)
	}
	clearItemMeta(service, account)
	WriteLog("del %s/%s", service, account)
	ui.Done("ok", fmt.Sprintf("deleted %s/%s", service, account))
}

func handlePurge() {
	service, account, err := argCredentialsLoose(os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(1)
	}
	start := time.Now()
	err = purgeSecret(service, account)
	logOpResult("purge", service+"/"+account, start, err)
	if err != nil {
		printError("purging secret: ", err)
		os.Exit(1)
	}
	clearItemMeta(service, account)
	WriteLog("purge %s/%s", service, account)
	ui.Done("ok", fmt.Sprintf("purged %s/%s", service, account))
}

// requireNativeStore returns the selected native backend, or a clear
// error when the configured backend does not support versioning.
func requireNativeStore() (*nativeStore, error) {
	ns, ok := currentStore.(*nativeStore)
	if !ok {
		return nil, fmt.Errorf("version history requires the native backend")
	}
	return ns, nil
}

// purgeSecret destroys ciphertext on the native backend. On backends
// that already delete destructively (Secret Service), it is Delete.
func purgeSecret(service, account string) error {
	if ns, ok := currentStore.(*nativeStore); ok {
		return ns.Purge(service, account)
	}
	return Delete(service, account)
}

func handleList() {
	jsonOut := hasFlag(os.Args, "--json")

	var positionals []string
	sortMode := ""
	for i := 2; i < len(os.Args); i++ {
		arg := os.Args[i]
		switch {
		case arg == "--json":
		case arg == "--hits":
			sortMode = "used"
		case strings.HasPrefix(arg, "--sort=") || strings.HasPrefix(arg, "--sort-by="):
			sortMode = arg[strings.Index(arg, "=")+1:]
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintln(os.Stderr, "error: unknown flag:", arg)
			os.Exit(1)
		default:
			positionals = append(positionals, arg)
		}
	}
	service, err := argService(positionals)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	start := time.Now()
	items, err := listWithUsage(service, sortMode)
	logOpResult("list", service, start, err)
	if err != nil {
		printError("listing secrets: ", err)
		os.Exit(1)
	}
	WriteLog("list: %d secrets", len(items))

	if jsonOut {
		b, _ := json.Marshal(items)
		fmt.Println(string(b))
		return
	}

	if len(items) == 0 {
		fmt.Println("No secrets stored.")
		return
	}

	if sortMode == "used" || sortMode == "hits" || sortMode == "recent" {
		rows := make([][]string, 0, len(items))
		for _, it := range items {
			last := "-"
			if it.LastAccessed != nil {
				last = it.LastAccessed.Format("2006-01-02 15:04:05")
			}
			rows = append(rows, []string{sanitizeField(it.Service), sanitizeField(it.Account), strconv.Itoa(it.AccessCount), last, sanitizeField(itemLabelText(it))})
		}
		ui.Table(os.Stdout, 2, []string{"SERVICE", "ACCOUNT", "HITS", "LAST ACCESSED", "LABEL"}, rows)
	} else {
		rows := make([][]string, 0, len(items))
		for _, it := range items {
			rows = append(rows, []string{sanitizeField(it.Service), sanitizeField(it.Account), sanitizeField(itemLabelText(it))})
		}
		ui.Table(os.Stdout, 2, []string{"SERVICE", "ACCOUNT", "LABEL"}, rows)
	}
}

// flagMarker prefixes the list label of a flagged secret so the alert is
// visible wherever the name is — including MCP/IPC list output that renders
// the same Item structs.
func flagMarker(it Item) string {
	if !it.RotationFlagged {
		return ""
	}
	return "[ROTATE] "
}

// itemLabelText composes the list LABEL cell: the rotation marker, the
// item's own label, then the api-key/provider badge and the last-test
// marker — all sourced from list enrichment (KTD1 sidecars). Metadata only;
// the cell is sanitized by the caller.
func itemLabelText(it Item) string {
	var parts []string
	if m := flagMarker(it); m != "" {
		parts = append(parts, strings.TrimSpace(m))
	}
	if it.Label != "" {
		parts = append(parts, it.Label)
	}
	if it.Type != "" || it.Provider != "" {
		var b string
		switch {
		case it.Type != "" && it.Provider != "":
			b = it.Type + ":" + it.Provider // [api-key:github]
		case it.Type != "":
			b = it.Type // [api-key]
		default:
			b = "key:" + it.Provider // [key:github]
		}
		parts = append(parts, "["+b+"]")
	}
	if it.LastTestVerdict != "" && it.LastTestAt != nil {
		sep := ""
		if !ui.Fancy(os.Stdout) {
			sep = " " // glyphs abut the age; words need a space
		}
		parts = append(parts, "["+verdictBadge(it.LastTestVerdict)+sep+relAge(time.Since(*it.LastTestAt))+"]")
	}
	if it.LastTestStale {
		parts = append(parts, "[STALE]")
	}
	return strings.Join(parts, " ")
}

// verdictBadge is the last-test marker: a glyph on a terminal (✓/✗/?, the
// flagMarker style) and a plain word on a pipe so redirected output stays
// undecorated.
func verdictBadge(verdict string) string {
	if ui.Fancy(os.Stdout) {
		switch verdict {
		case verdictValid:
			return "✓"
		case verdictInvalid:
			return "✗"
		default:
			return "?"
		}
	}
	switch verdict {
	case verdictValid:
		return "ok"
	case verdictInvalid:
		return "bad"
	default:
		return "?"
	}
}

// relAge renders a duration compactly for the test marker: <1m, 5m, 3h, 2d,
// 4mo.
func relAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return "<1m"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d < 30*24*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	default:
		return fmt.Sprintf("%dmo", int(d.Hours()/(24*30)))
	}
}

func handleReveal() {
	service, account, err := argCredentialsLoose(os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(1)
	}
	start := time.Now()
	if err := requireUserPresence(context.Background(), fmt.Sprintf("reveal %s/%s", service, account), loadAgentPolicyOrDefault()); err != nil {
		logOpResult("reveal", service+"/"+account, start, err)
		printError("user-presence gate: ", err)
		os.Exit(1)
	}
	secret, err := Get(service, account)
	logOpResult("reveal", service+"/"+account, start, err)
	if err != nil {
		printError("getting secret: ", err)
		os.Exit(1)
	}
	WriteLog("reveal %s/%s caller=cli", service, account)
	warnIfFlagged(service, account)
	fmt.Print(secret)
}

func handleIPC() {
	if len(os.Args) != 4 {
		usage()
		os.Exit(1)
	}
	method := os.Args[2]
	jsonArgs := os.Args[3]
	WriteLog("ipc %s", method)
	runIPC(method, jsonArgs)
}

func handleResolve() {
	service, account, err := argCredentialsLoose(os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage()
		os.Exit(1)
	}
	start := time.Now()
	secret, err := Resolve(context.Background(), service, account, true, true)
	if retryLockedRead(err) {
		secret, err = Resolve(context.Background(), service, account, true, true)
	}
	logOpResult("resolve", service+"/"+account, start, err)
	if err != nil {
		printError("resolving secret: ", err)
		os.Exit(1)
	}
	WriteLog("resolve %s/%s caller=cli", service, account)
	warnIfFlagged(service, account)
	fmt.Print(secret)
}

func handleImport() {
	if len(os.Args) < 3 {
		usage()
		os.Exit(1)
	}
	source := os.Args[2]
	var err error
	ctx := context.Background()
	switch source {
	case "1password", "op":
		vault := ""
		if len(os.Args) >= 4 {
			vault = os.Args[3]
		}
		err = ImportOnePassword(ctx, vault)
	case "bitwarden", "bw":
		err = ImportBitwarden(ctx)
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		printError("importing: ", err)
		os.Exit(1)
	}
	WriteLog("import %s", source)
	ui.Done("ok", "imported from "+source)
}

func handleLogs() {
	if len(os.Args) >= 3 {
		switch os.Args[2] {
		case "verify":
			handleLogsVerify()
			return
		case "seal":
			handleLogsSeal()
			return
		}
	}
	n := 50
	jsonOut := false
	for i := 2; i < len(os.Args); i++ {
		if os.Args[i] == "--json" {
			jsonOut = true
			continue
		}
		if v, err := strconv.Atoi(os.Args[i]); err == nil && v > 0 {
			n = v
		}
	}
	if jsonOut {
		lines, err := ReadLogJSON(n)
		if err != nil {
			printError("reading log: ", err)
			os.Exit(1)
		}
		b, _ := json.Marshal(lines)
		fmt.Println(string(b))
		return
	}
	lines, err := ReadLog(n)
	if err != nil {
		printError("reading log: ", err)
		os.Exit(1)
	}
	for _, l := range lines {
		fmt.Println(l)
	}
}

// handleLogsVerify checks the log's hash chain: pairwise consistency, a
// sidecar head match, and — with --anchor — that every sealed head still
// appears in the surviving chain. Exit 1 means tampering evidence.
func handleLogsVerify() {
	anchor := ""
	jsonOut := false
	for i := 3; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--json":
			jsonOut = true
		case "--anchor":
			if i+1 < len(os.Args) {
				anchor = os.Args[i+1]
				i++
			}
		}
	}
	logPath := LogPath()
	rep, err := verifyLogChain(logPath, chainStatePath(logPath), anchor)
	if err != nil {
		printError("verifying log chain: ", err)
		os.Exit(1)
	}
	if jsonOut {
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
	} else {
		printChainReport(rep, anchor)
	}
	if rep.Tampered() {
		os.Exit(1)
	}
}

// handleLogsSeal appends the current chain head to a user-chosen anchor
// file. Anchored heads that later disappear from the chain prove the log
// was rewritten — the same-uid recompute escape closed by keeping the
// anchor outside the state dir (a synced repo, another machine).
func handleLogsSeal() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: omaseal logs seal <anchor-file>")
		os.Exit(2)
	}
	logPath := LogPath()
	unlock := sharedLogLock(logPath)
	head := resumeChainHead(logPath)
	unlock()
	if head == chainGenesis {
		printError("sealing log chain: ", fmt.Errorf("no chained lines yet — the log is empty or predates chaining"))
		os.Exit(1)
	}
	if err := sealHead(os.Args[3], head); err != nil {
		printError("sealing log chain: ", err)
		os.Exit(1)
	}
	fmt.Printf("sealed %s → %s\n", head[:16], os.Args[3])
}

// chainStatePath locates the sidecar head next to the log file.
func chainStatePath(logPath string) string {
	return filepath.Join(filepath.Dir(logPath), "omaseal.chain")
}

func printChainReport(rep *chainReport, anchor string) {
	if rep.LinesChecked == 0 {
		fmt.Println("log chain: empty — no lines checked")
		return
	}
	if rep.ChainedLines == 0 {
		fmt.Printf("log chain: %d lines, none chained yet (pre-chain history only)\n", rep.LinesChecked)
		return
	}
	status := "verified"
	if rep.StartsMidChain {
		status = "verified (starts mid-chain — log truncated at some point)"
	}
	fmt.Printf("log chain: %s — %d/%d lines chained, head %s\n",
		status, rep.ChainedLines, rep.LinesChecked, rep.Head[:16])
	if rep.DivergenceLine != 0 {
		fmt.Printf("  TAMPER: line %d — %s\n", rep.DivergenceLine, rep.DivergenceReason)
	}
	if rep.SidecarMismatch {
		fmt.Println("  TAMPER: sidecar head disagrees with the log tail")
	}
	for head, ok := range rep.Anchors {
		if ok {
			fmt.Printf("  anchor %.16s: present in chain\n", head)
		} else {
			fmt.Printf("  TAMPER: anchored head %.16s is absent — history rewritten since that seal\n", head)
		}
	}
	if anchor != "" && len(rep.Anchors) == 0 {
		fmt.Printf("  note: %s has no usable anchor entries\n", anchor)
	}
}

// selftestRoundTrip runs a set/get/delete round-trip against the live keyring.
// The probe uses a fixed name and is removed before writing, so a key left
// behind by a timed-out or killed run is cleaned up on the next run.
func selftestRoundTrip() error {
	service := "omaseal-selftest"
	account := "selftest"
	secret := fmt.Sprintf("omaseal-selftest-%d", time.Now().UnixNano())

	_ = Delete(service, account) // clear any orphan from a previous timed-out run
	if err := Set(service, account, secret); err != nil {
		return fmt.Errorf("set: %w", err)
	}
	got, err := Get(service, account)
	if err != nil {
		_ = Delete(service, account)
		return fmt.Errorf("get: %w", err)
	}
	if got != secret {
		_ = Delete(service, account)
		return fmt.Errorf("compare: round-trip mismatch")
	}
	if err := Delete(service, account); err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	// Only a not-found error proves the delete took effect; any other error
	// (keyring outage, permission) would falsely pass the verification.
	if _, err := Get(service, account); err == nil {
		return fmt.Errorf("verify-delete: secret still readable after delete")
	} else if codeFromError(err) != "not_found" {
		return fmt.Errorf("verify-delete: %w", err)
	}
	WriteLog("selftest passed")
	return nil
}

// handleSelfTest runs a set/get/delete round-trip against the live keyring.
// Agents and users can call it to verify the whole stack end to end.
func handleSelfTest() {
	if err := selftestRoundTrip(); err != nil {
		printError("selftest ", err)
		os.Exit(1)
	}
	ui.Done("selftest ok: set/get/delete round-trip passed", "keyring round-trip passed (set, get, delete)")
}

// readSecretFrom bounds the IPC read so a held-open pipe cannot stall it.
func readSecretFrom(r io.Reader, d time.Duration) (string, error) {
	type result struct {
		s   string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		// Cap the read — a same-uid caller piping an endless stream should
		// hit a bound, not grow memory for the full deadline. Over-cap is an
		// error, not silent truncation — a truncated secret is worse than none.
		const maxSecret = 1 << 20
		b, err := io.ReadAll(io.LimitReader(r, maxSecret+1))
		if err == nil && len(b) > maxSecret {
			err = fmt.Errorf("secret exceeds %d bytes", maxSecret)
		}
		ch <- result{strings.TrimSuffix(string(b), "\n"), err}
	}()
	select {
	case r := <-ch:
		return r.s, r.err
	case <-time.After(d):
		return "", fmt.Errorf("timed out waiting for the secret on stdin")
	}
}

// readSecret reads a secret from stdin without a trailing newline.
func readSecret() (string, error) {
	if !isStdinTTY() {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", err
		}
		return strings.TrimSuffix(string(b), "\n"), nil
	}

	fmt.Fprint(os.Stderr, "Enter secret: ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr) // ReadPassword does not echo the newline
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func isStdinTTY() bool {
	return isTerminal(os.Stdin)
}

func isTerminal(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

func hasFlag(args []string, name string) bool {
	for _, a := range args[1:] {
		if a == name {
			return true
		}
	}
	return false
}
