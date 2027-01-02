package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/duketopceo/OmaSeal/engine/ui"
	"github.com/spf13/cobra"
)

// The command tree.
//
// Every command here is a thin front for a legacy handler: the handlers keep
// reading os.Args exactly as they always did, so argument parsing, output,
// exit codes, user-presence gating and audit logging are the code that already
// shipped. This layer only owns naming, grouping, help and aliases.
//
// Cobra flag parsing is switched off on every leaf (DisableFlagParsing), so a
// secret-bearing or plugin-parsed argv reaches the handler untouched. Flags
// are declared only so they show up in `--help`.

// Group IDs for the top-level help.
const (
	groupSecrets = "secrets"
	groupAgents  = "agents"
	groupHealth  = "health"
	groupSetup   = "setup"
)

// legacyRun hands an argv (without the program name) to the pre-cobra
// dispatcher. A variable so tests can capture the translation.
var legacyRun = runLegacy

// activeCmd is the command being executed, for usage() on argument errors.
var activeCmd *cobra.Command

// cmdSpec describes one command in the tree.
type cmdSpec struct {
	path    string // space-separated, e.g. "agent mode"
	use     string // argument synopsis, e.g. "<service> <account>"
	short   string
	long    string
	example string
	group   string // top-level help group (top-level commands only)
	aliases []string
	hidden  bool
	flags   []string // "name|description" documented flags
	// legacy is the argv prefix handed to the legacy dispatcher; the
	// command's own arguments are appended.
	legacy []string
	// rewrite, when set, maps the command's arguments to the full legacy argv.
	rewrite func(args []string) ([]string, error)
	// serve marks a group whose bare invocation runs its legacy handler.
	serve bool
	// loose lets a serving group take positional words that are not
	// subcommands (`logs 25`).
	loose bool
}

// cliSpecs is the whole surface, visible commands first, then the hidden
// legacy names kept for one release.
var cliSpecs = []cmdSpec{
	// ── Secrets ─────────────────────────────────────────────────────────────
	{path: "set", use: "<service> <account>", group: groupSecrets,
		short:   "Store a secret read from stdin",
		long:    "Store a secret read from stdin (hidden prompt on a terminal).\n\nWith --ask, pop up a dialog for the value instead — meant for agents: the value never passes through the caller.\n\n--type/--provider/--cf-email/--cf-auth also write the item's label (see `omaseal label`), so a stored key is testable in one step. When the item is labeled as an api-key with a known provider, the new value is tested automatically; a key test line is printed to stderr while stdout remains ok.",
		example: "  omaseal set openrouter default < key.txt\n  omaseal set --ask openrouter default\n  omaseal set github token --provider github < pat.txt",
		flags:   []string{"ask|prompt in a dialog instead of reading stdin", "type=|also label the item type, e.g. api-key", "provider=|also label the provider (openrouter, groq, github, cloudflare)", "cf-email=|Cloudflare global-key auth email label", "cf-auth=|Cloudflare auth form label: global or token"},
		rewrite: func(args []string) ([]string, error) {
			rest, found := takeFlag(args, "--ask")
			if found {
				return append([]string{"ask-save"}, rest...), nil
			}
			return append([]string{"set"}, args...), nil
		}},
	{path: "get", use: "<service> <account>", group: groupSecrets,
		short:   "Print a stored secret",
		long:    "Print a stored secret, raw, to stdout (never decorated, safe to pipe).\n\n--reveal asks for user presence first; --resolve also consults 1Password/Bitwarden and caches the result.",
		example: "  omaseal get openrouter default\n  omaseal get omaseal://openrouter/default\n  omaseal get --reveal openrouter default",
		flags:   []string{"reveal|require a user-presence confirmation first", "resolve|look in keyring, 1Password, Bitwarden or prompt, and cache", "version=|print version N instead of the active value"},
		rewrite: rewriteGet},
	{path: "history", use: "<service> <account>", group: groupSecrets,
		short:   "Show a secret's version history",
		long:    "Show version numbers and timestamps — never values. `get --version N` prints a specific version's value.",
		example: "  omaseal history openrouter default",
		rewrite: func(args []string) ([]string, error) {
			return append([]string{"history"}, args...), nil
		}},
	{path: "ls", use: "[service]", group: groupSecrets, aliases: []string{"list"},
		short:   "List stored secrets",
		example: "  omaseal ls\n  omaseal ls --sort=used\n  omaseal ls omaseal://browseros/\n  omaseal ls --json",
		flags:   []string{"json|machine-readable output", "sort=|used, recent or name"},
		legacy:  []string{"list"}},
	{path: "rm", use: "<service> <account>", group: groupSecrets, aliases: []string{"del", "delete"},
		short:   "Delete a stored secret",
		long:    "Hide a stored secret. The value and its history stay in the native store and can still be read with `get --version` until you pass --purge, which destroys all ciphertext and keeps only the last version number so numbers are never reused.",
		flags:   []string{"purge|destroy all stored ciphertext; history values become unreadable"},
		legacy:  []string{"del"},
		rewrite: rewriteRm},
	{path: "run", use: "-- <command>", group: groupSecrets,
		short:   "Run a command with secrets injected into its environment",
		long:    "Run a command with secrets injected into its environment. Nothing touches disk and the value never appears in argv.\n\n  omaseal run -e NAME=<service>/<account> [-e ...] [--resolve] -- <command> [args...]",
		example: "  omaseal run -e OPENROUTER_API_KEY=openrouter/default -- hermes",
		flags:   []string{"e=|NAME=service/account binding (repeatable)"},
		legacy:  []string{"run"}},
	{path: "sudo", use: "-- <command>", group: groupSecrets,
		short:  "Run sudo, feeding your password after a presence check",
		long:   "Run sudo, feeding your password after a presence check.\n\n  omaseal sudo [-r <service>/<account>] -- <command> [args...]",
		legacy: []string{"sudo"}},
	{path: "flag", use: "<service> <account> [reason]", group: groupSecrets,
		short:   "Mark a secret for rotation (leaked, stale)",
		long:    "Mark a stored secret as needing rotation — e.g. an agent saw the value leak into a log or transcript. Reads still work but every surface warns until a new value is stored.",
		example: "  omaseal flag openrouter default key printed into transcript\n  omaseal flag omaseal://openrouter/default",
		legacy:  []string{"flag"}},
	{path: "unflag", use: "<service> <account>", group: groupSecrets,
		short:  "Clear a rotation flag without storing a new value",
		legacy: []string{"unflag"}},
	{path: "label", use: "<service> <account>", group: groupSecrets,
		short:   "Label a secret as an API key for a provider",
		long:    "Label a stored secret with a type and provider so `omaseal test` knows which endpoint checks it.\n\nBare `omaseal label <service> <account>` prints the current labels; --clear removes them. `--suggest` reads unlabeled items locally and proposes a provider from the known key prefixes — values are never printed or sent anywhere; --apply writes the suggestions.",
		example: "  omaseal label openrouter default --type api-key --provider openrouter\n  omaseal label cloudflare prod --provider cloudflare --cf-auth global --cf-email ops@example.com\n  omaseal label --suggest --apply",
		flags:   []string{"type=|item type, e.g. api-key", "provider=|provider identity: openrouter, groq, github, cloudflare", "cf-email=|Cloudflare global-key auth email", "cf-auth=|Cloudflare auth form: global or token", "clear|remove the item's labels", "suggest|propose providers for unlabeled items by key prefix", "apply|with --suggest: write the suggested labels"},
		legacy:  []string{"label"}},
	{path: "test", use: "<service> <account>", group: groupSecrets,
		short:   "Test a labeled API key against its provider",
		long:    "Test a labeled API key against its provider's pinned check endpoint and print a verdict: valid, invalid, or could_not_test. The key is read in-process and only ever sent to the provider — the verdict is all that is printed or stored. Exit code: 0 valid, 1 invalid, 2 could_not_test.\n\n`omaseal test --all` sweeps every labeled key with ~4 concurrent workers paced at one request per second per provider, so N keys for one provider take at least ~N seconds — a large vault runs minutes, and a store lock mid-run ends it early with interrupted:true. Results persist per item as they complete, so a re-run resumes where it stopped (fresh verdicts are served cached, not re-egressed) — expect the whole sweep to take longer than one ~15-minute unlock window on a big vault.\n\nA valid verdict expires after 7 days (or sooner when the provider reports key_expiry). --stale narrows --all to untested keys and verdicts past expires_at; invalid verdicts are skipped until replaced.",
		example: "  omaseal test openrouter default\n  omaseal test github token --json\n  omaseal test --all --provider github --limit 10 --json\n  omaseal test --all --stale",
		flags:   []string{"json|verdict object, or NDJSON progress + summary with --all", "all|test every labeled key", "stale|with --all: only untested or expired verdicts; skip invalid", "provider=|with --all: only keys for this provider", "limit=|with --all: cap the number of keys tested"},
		legacy:  []string{"test"}},

	// ── Agents ──────────────────────────────────────────────────────────────
	{path: "agent", group: groupAgents,
		short: "Control how AI agents may reach your secrets (open, ask, lock)"},
	{path: "agent mode", use: "<open|ask|lock> [minutes]",
		short:   "Set the agent trust mode",
		long:    "Set the agent trust mode. Loosening it asks for user presence (fingerprint or a dialog) first and gives up with a clear message after a minute if nobody answers.",
		example: "  omaseal agent mode ask 30\n  omaseal agent mode lock",
		flags:   []string{"ungated|with ask: skip presence when no mechanism exists (deliberate opt-out)"},
		legacy:  []string{"agent", "mode"}},
	{path: "unlock", aliases: []string{"agentunlock"}, hidden: true, short: "Unlock the shared agent session", flags: []string{"passphrase-stdin|native backend: read the store passphrase from stdin", "terminal|use a private, interactive terminal instead of the desktop"}, legacy: []string{"agent", "unlock"}},
	{path: "lock", hidden: true, short: "Revoke agent access and cancel pending requests", legacy: []string{"agent", "lock"}},
	{path: "status", hidden: true, short: "Show session and prompt settings", flags: []string{"json|machine-readable output"}, legacy: []string{"agent", "status"}},
	{path: "settings", hidden: true, short: "Choose session duration and unlock prompts", legacy: []string{"settings"}},
	{path: "requests", hidden: true, short: "Show a pending desktop unlock request", legacy: []string{"requests"}},
	{path: "herdr", hidden: true, use: "[status|test|watch]", short: "Inspect Herdr routing, test a notice or watch pending requests", legacy: []string{"herdr"}},
	{path: "agent herdr", use: "[status|test|watch]", short: "Inspect Herdr routing, test a notice or watch pending requests", legacy: []string{"herdr"}},
	{path: "agent unlock", short: "Unlock an agent session (ask mode)",
		flags:  []string{"passphrase-stdin|native backend: read the store passphrase from stdin", "terminal|use a private, interactive terminal instead of the desktop"},
		legacy: []string{"agent", "unlock"}},
	{path: "agent lock", short: "Revoke the agent session", legacy: []string{"agent", "lock"}},
	{path: "agent watch", short: "Watch OS lock/sleep events and relock sessions",
		long:   "Watch OS lock/sleep events and relock sessions. Runs in the foreground — install contrib/systemd/omaseal-lockwatch.service or contrib/launchd/ to run it as a service. Exits nonzero where no lock-event mechanism exists.",
		legacy: []string{"agent", "watch"}},
	{path: "agent status", short: "Show agent policy and session",
		flags: []string{"json|machine-readable output"}, legacy: []string{"agent", "status"}},
	{path: "agent keepalive", use: "[on|off]", aliases: []string{"keep-alive"},
		short: "Renew the session on activity (ask mode)", legacy: []string{"agent", "keepalive"}},
	{path: "agent primary", use: "<name>", short: "Set your main agent", legacy: []string{"agent", "primary"}},
	{path: "agent defaults", use: "[names... | --clear]", short: "Show or set the assigned default agents",
		legacy: []string{"agent", "defaults"}},

	{path: "mcp", group: groupAgents, serve: true,
		short:  "The MCP server and agent wiring",
		long:   "The MCP server and agent wiring.\n\nBare `omaseal mcp` starts the stdio server (what agents launch); `omaseal mcp serve` is the explicit spelling.",
		legacy: []string{"mcp"}},
	{path: "mcp serve", short: "Start the MCP stdio server", legacy: []string{"mcp"}},
	{path: "mcp install", use: "<agent>",
		short:   "Write the OmaSeal MCP entry into an agent's config",
		long:    "Write the OmaSeal MCP entry into an agent's config.\n\n<agent> wires one agent; --detected wires every agent found here plus your defaults; --all wires every known agent.",
		example: "  omaseal mcp install hermes\n  omaseal mcp install --detected",
		flags:   []string{"detected|every detected agent plus your defaults and primary", "all|every known agent", "dir=|write the project-level config in this directory"},
		rewrite: rewriteMCPInstall},
	{path: "mcp status", short: "Show detected and installed agent configs",
		flags: []string{"json|machine-readable output"}, legacy: []string{"mcp", "status"}},

	{path: "policy", group: groupAgents, serve: true, aliases: []string{"manifest", "robots"},
		short:  "The agent access policy (which agents may read which secrets)",
		legacy: []string{"manifest"}},
	{path: "policy show", short: "Show the policy", legacy: []string{"manifest", "show"}},
	{path: "policy init", short: "Create a starter policy", legacy: []string{"manifest", "init"}},
	{path: "policy check", use: "<service> <account>", short: "Check what the policy says about one secret",
		legacy: []string{"manifest", "check"}},
	{path: "policy path", short: "Print the policy file path", legacy: []string{"manifest", "path"}},
	{path: "policy audit", short: "Audit recent access against the policy",
		flags: []string{"json|machine-readable output"}, legacy: []string{"manifest", "audit"}},
	{path: "policy apply", use: "<file>", short: "Apply a reviewed policy change",
		flags: []string{"yes|apply non-expanding changes without asking"}, legacy: []string{"manifest", "apply"}},

	// ── Health ──────────────────────────────────────────────────────────────
	{path: "doctor", group: groupHealth, serve: true, loose: true,
		short: "Check the environment (and run setup, selftest or ping)",
		long:  "Check the environment and dependencies.\n\n  doctor setup      guided onboarding: checks, then agent wiring\n  doctor selftest   keyring round-trip test\n  doctor ping       health check as JSON",
		flags: []string{"json|machine-readable output"}, legacy: []string{"doctor"}},
	{path: "doctor setup", short: "Guided onboarding: doctor + agent wiring",
		flags: []string{"yes|wire every detected agent without asking"}, legacy: []string{"setup"}},
	{path: "doctor selftest", short: "Keyring round-trip test", legacy: []string{"selftest"}},
	{path: "doctor ping", short: "Health check (JSON with --json)", flags: []string{"json|machine-readable output"},
		legacy: []string{"ping"}},
	{path: "doctor update", short: "Check for a newer release and verify GitHub SHA-256 pairing",
		flags: []string{"json|machine-readable output"}, legacy: []string{"doctor", "update"}},
	{path: "update", group: groupHealth, aliases: []string{"upgrade"},
		short:  "Update the binary in place from a verified GitHub release",
		long:   "Check the exact release commit against main CI, verify GitHub's asset digests and checksums, then stage and verify the standalone Linux or macOS CLI. A failed post-install check restores the old executable. The previous binary is kept as <path>.previous.",
		flags:  []string{"check|report update availability without installing", "force|replace even when the version matches", "version=|install a specific release tag", "json|machine-readable output"},
		legacy: []string{"update"}},
	{path: "tui", group: groupHealth,
		short:  "Open the interactive terminal console (metadata and health only)",
		long:   "Full-screen terminal console with a filterable secret index, live doctor results, and agent-session state.\n\nThe console reads metadata only. Press u, s or p to leave the console for unlock, settings or pending requests.\n\nKeys: 1/2/3 or tab switch panels, j/k move, / filter, r refresh, ? help, q quit.",
		flags:  []string{},
		legacy: []string{"tui"}},
	{path: "stats", group: groupHealth, aliases: []string{"analytics"},
		short: "Access analytics and usage leaderboard",
		flags: []string{"json|machine-readable output"}, legacy: []string{"stats"}},
	{path: "logs", use: "[n]", group: groupHealth, serve: true, loose: true,
		short: "Show recent non-secret log lines",
		flags: []string{"json|machine-readable output"}, legacy: []string{"logs"}},
	{path: "logs verify", short: "Check the log's hash chain for tampering",
		flags: []string{"anchor=|file of sealed heads to check", "json|machine-readable output"}, legacy: []string{"logs", "verify"}},
	{path: "logs seal", use: "<file>", short: "Anchor the current chain head to a file", legacy: []string{"logs", "seal"}},

	// ── Setup ───────────────────────────────────────────────────────────────
	{path: "import", group: groupSetup, short: "Bring secrets in from another store"},
	{path: "import 1password", use: "[vault]", aliases: []string{"op"}, short: "Import all 1Password items",
		legacy: []string{"import", "1password"}},
	{path: "import bitwarden", aliases: []string{"bw"}, short: "Import all Bitwarden items",
		legacy: []string{"import", "bitwarden"}},
	{path: "import secretservice", short: "Copy every Secret Service item into the native store",
		flags:  []string{"dry-run|show the plan only", "yes|skip the confirmation"},
		legacy: []string{"migrate"}},
	{path: "keyring", group: groupSetup, serve: true, short: "Inspect or password-protect the system keyring",
		legacy: []string{"keyring"}},
	{path: "keyring status", short: "Show the keyring state", legacy: []string{"keyring", "status"}},
	{path: "keyring migrate", short: "Move secrets into a password-protected keyring",
		flags:  []string{"dry-run|show the plan only", "delete-old|remove the old collection after verifying", "yes|skip the confirmation"},
		legacy: []string{"keyring", "migrate"}},
	{path: "provider", group: groupSetup, short: "The Secret Service provider daemon"},
	{path: "provider serve", short: "Own org.freedesktop.secrets on this session bus", legacy: []string{"provider", "serve"}},
	{path: "provider status", short: "Show the current name owner and enabled state",
		flags: []string{"json|machine-readable output"}, legacy: []string{"provider", "status"}},
	{path: "provider enable", short: "Install the activation file and systemd user unit", legacy: []string{"provider", "enable"}},
	{path: "provider disable", short: "Stop the daemon and remove activation files", legacy: []string{"provider", "disable"}},
	{path: "backup", group: groupSetup, serve: true, loose: true, short: "Encrypted full-copy backup (tar.gz, age-encrypted)",
		long:    "Encrypted full-copy backup — the cloud-copy gap. `export` writes a single .omaseal-backup (store + identity + policy) encrypted to a saved age recipient; `restore` verifies a SHA-256 manifest and stages files for inspection. Plaintext export is never offered.",
		example: "  omaseal backup set-recipient age1...\n  omaseal backup export ~/backups/omaseal.omaseal-backup\n  omaseal backup restore ~/backups/omaseal.omaseal-backup --dry-run",
		legacy:  []string{"backup"}},
	{path: "backup export", use: "[path]", short: "Write an age-encrypted backup file",
		flags: []string{"recipient=|age1... recipient (repeatable)", "out=|output path"}, legacy: []string{"backup", "export"}},
	{path: "backup restore", use: "<backup>", short: "Verify and stage a backup for restore",
		flags: []string{"dry-run|verify and print the plan only", "force|overwrite --to directory", "identity=|age-secret-... to decrypt", "to=|staging directory"}, legacy: []string{"backup", "restore"}},
	{path: "backup set-recipient", use: "age1...", short: "Save the backup recipient (plaintext export is never offered)", legacy: []string{"backup", "set-recipient"}},
	{path: "backup show-recipient", short: "Show the saved backup recipients", legacy: []string{"backup", "show-recipient"}},

	{path: "recipients", group: groupSetup,
		short: "Additional machines that can decrypt the native store"},
	{path: "recipients list", short: "List the local public key and additional recipients",
		flags:  []string{"json|machine-readable output"},
		legacy: []string{"recipients", "list"}},
	{path: "recipients add", use: "<age1-pubkey> --name <name>",
		short:   "Add a machine recipient and re-encrypt every secret to it",
		long:    "Add an age X25519 public key as a recipient and re-encrypt every stored secret so that machine can decrypt them.\n\nThis is a weakening change (another key can read every secret) and asks for user presence first. The local identity's passphrase wrap is not changed.",
		example: "  omaseal recipients add age1example... --name replica",
		flags:   []string{"name=|short name for this machine (required)"},
		legacy:  []string{"recipients", "add"}},
	{path: "recipients rm", use: "<name|age1-pubkey>", aliases: []string{"remove"},
		short:  "Remove a recipient and re-encrypt so its key can no longer decrypt",
		legacy: []string{"recipients", "rm"}},
	{path: "recipients local", short: "Print this machine's age public key (for the other machine to add)",
		legacy: []string{"recipients", "local"}},

	{path: "features", group: groupSetup, aliases: []string{"feature"}, serve: true, loose: true,
		short:   "Enable optional capabilities (Hermes secrets, Tailscale sync)",
		long:    "Manage optional capabilities without editing YAML or copying scripts: Hermes secret source and one-way Tailscale device sync. Status reads config and file metadata only and never reads secret values.",
		example: "  omaseal features\n  omaseal features status hermes\n  omaseal features enable hermes --env OPENROUTER_API_KEY=openrouter/default\n  omaseal features enable tailscale-sync --role replica\n  omaseal features enable tailscale-sync --role primary --hosts replica-b,replica-c",
		flags:   []string{"json|machine-readable output"}, legacy: []string{"features"}},
	{path: "features list", short: "List optional features and their state", flags: []string{"json|machine-readable output"},
		legacy: []string{"features", "list"}},
	{path: "features status", use: "[name]", short: "Show feature status and checks", flags: []string{"json|machine-readable output"},
		legacy: []string{"features", "status"}},
	{path: "features enable", use: "<name> [flags]", short: "Enable or configure a feature",
		flags:  []string{"env=|hermes: NAME=service/account mapping (repeatable)", "role=|tailscale-sync: primary or replica", "hosts=|tailscale-sync primary: replica SSH hosts (repeatable)", "replace-existing-store|tailscale-sync replica: back up a store that holds items, then proceed", "yes|never prompt"},
		legacy: []string{"features", "enable"}},
	{path: "features disable", use: "<name>", short: "Disable a feature and remove managed files",
		legacy: []string{"features", "disable"}},

	// ── Hidden: plumbing and the pre-revamp names, kept for one release ─────
	{path: "ipc", use: "<method> <json-args>", hidden: true, short: "JSON IPC for other plugins", legacy: []string{"ipc"}},
	{path: "jev", hidden: true, short: "Optional Jev decision layer", legacy: []string{"jev"}},
	{path: "clipclear", hidden: true, short: "Clear the clipboard if it still holds a secret", legacy: []string{"clipclear"}},
	{path: "version", hidden: true, short: "Print the version", legacy: []string{"version"}},
	{path: "ask-save", use: "<service> <account>", hidden: true, short: "Prompt for a secret and store it (use: set --ask)", legacy: []string{"ask-save"}},
	{path: "reveal", use: "<service> <account>", hidden: true, short: "Print a secret after presence (use: get --reveal)", legacy: []string{"reveal"}},
	{path: "resolve", use: "<service> <account>", hidden: true, short: "Resolve and cache a secret (use: get --resolve)", legacy: []string{"resolve"}},
	{path: "ping", hidden: true, short: "Health check (use: doctor ping)", legacy: []string{"ping"}},
	{path: "selftest", hidden: true, short: "Keyring round-trip (use: doctor selftest)", legacy: []string{"selftest"}},
	{path: "setup", hidden: true, short: "Onboarding (use: doctor setup)", legacy: []string{"setup"}},
	{path: "migrate", hidden: true, short: "Secret Service to native store (use: import secretservice)", legacy: []string{"migrate"}},
	{path: "mcp install-all", hidden: true, short: "Write MCP config for every known agent (use: mcp install --all)", legacy: []string{"mcp", "install-all"}},
	{path: "mcp install-detected", hidden: true, short: "Wire detected agents (use: mcp install --detected)", legacy: []string{"mcp", "install-detected"}},
}

// takeFlag removes every occurrence of name from args (stopping at "--") and
// reports whether it was present.
func takeFlag(args []string, name string) ([]string, bool) {
	out := make([]string, 0, len(args))
	found := false
	for i, a := range args {
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		if a == name {
			found = true
			continue
		}
		out = append(out, a)
	}
	return out, found
}

// rewriteGet folds `reveal` and `resolve` into `get`. Each keeps its own
// legacy handler — and with it its gate — so `get --reveal` is `reveal`,
// byte for byte, and plain `get` is untouched.
func rewriteGet(args []string) ([]string, error) {
	rest, reveal := takeFlag(args, "--reveal")
	rest, resolve := takeFlag(rest, "--resolve")
	rest, ver, hasVer := takeFlagValue(rest, "--version")
	switch {
	case reveal && resolve:
		return nil, fmt.Errorf("--reveal and --resolve are mutually exclusive")
	case hasVer:
		return append([]string{"getver", ver}, rest...), nil
	case reveal:
		return append([]string{"reveal"}, rest...), nil
	case resolve:
		return append([]string{"resolve"}, rest...), nil
	}
	return append([]string{"get"}, rest...), nil
}

// takeFlagValue removes a `--name N` or `--name=N` flag and returns its
// value plus whether the flag was present. An empty value ( `--name=` or
// a bare `--name` at the end) is distinct from an absent flag.
func takeFlagValue(args []string, name string) ([]string, string, bool) {
	out := make([]string, 0, len(args))
	val := ""
	found := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		if a == name && i+1 < len(args) {
			val = args[i+1]
			found = true
			i++
			continue
		}
		if a == name {
			found = true
			continue
		}
		if rest, ok := strings.CutPrefix(a, name+"="); ok {
			val = rest
			found = true
			continue
		}
		out = append(out, a)
	}
	return out, val, found
}

// rewriteRm folds `--purge` into the destructive `purge` handler. Plain
// `rm` stays `del` (tombstone, history retained).
func rewriteRm(args []string) ([]string, error) {
	rest, purge := takeFlag(args, "--purge")
	if purge {
		return append([]string{"purge"}, rest...), nil
	}
	return append([]string{"del"}, rest...), nil
}

// rewriteMCPInstall folds install-all and install-detected into install.
func rewriteMCPInstall(args []string) ([]string, error) {
	rest, detected := takeFlag(args, "--detected")
	rest, all := takeFlag(rest, "--all")
	switch {
	case detected && all:
		return nil, fmt.Errorf("--detected and --all are mutually exclusive")
	case detected:
		return append([]string{"mcp", "install-detected"}, rest...), nil
	case all:
		return append([]string{"mcp", "install-all"}, rest...), nil
	}
	return append([]string{"mcp", "install"}, args...), nil
}

// legacyArgv returns the legacy argv for an invocation of s with args.
func (s *cmdSpec) legacyArgv(args []string) ([]string, error) {
	if s.rewrite != nil {
		return s.rewrite(args)
	}
	return append(append([]string{}, s.legacy...), args...), nil
}

func wantsHelp(args []string) bool {
	return len(args) > 0 && (args[0] == "-h" || args[0] == "--help")
}

// runSpec is the RunE of every command.
func (s *cmdSpec) runSpec(cmd *cobra.Command, args []string) error {
	activeCmd = cmd
	if wantsHelp(args) {
		return cmd.Help()
	}
	// A group that serves (bare `mcp` runs the server) must not swallow a
	// mistyped subcommand: `omaseal mcp instal` is an error, not a server.
	if s.serve && !s.loose && len(args) > 0 && !strings.HasPrefix(args[0], "-") && cmd.HasSubCommands() {
		return fmt.Errorf("unknown command %q for %q", args[0], cmd.CommandPath())
	}
	if len(s.legacy) == 0 && s.rewrite == nil {
		// A pure group (`agent`, `import`, `provider`): bare shows help; an
		// unknown word is an error, as `omaseal agent bogus` always was.
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			return fmt.Errorf("unknown command %q for %q", args[0], cmd.CommandPath())
		}
		return cmd.Help()
	}
	argv, err := s.legacyArgv(args)
	if err != nil {
		return err
	}
	// Spellings the legacy handler logs or branches on by name are passed as
	// typed, so audit lines for old invocations stay identical.
	if called := cmd.CalledAs(); called != cmd.Name() && (called == "op" || called == "bw" || called == "keep-alive") {
		if idx := strings.Count(s.path, " "); s.rewrite == nil && len(argv) > idx {
			argv[idx] = called
		}
	}
	legacyRun(argv)
	return nil
}

func newRootCmd() *cobra.Command {
	cobra.EnableCommandSorting = false
	root := &cobra.Command{
		Use:   appName,
		Short: "Your system keyring, for you and your AI agents",
		Long:  "OmaSeal — system keyring for Omarchy.\n\nStore API keys once, hand them to agents only when you allow it, and keep an audit trail.",
		Example: "  omaseal set openrouter default < key.txt\n" +
			"  omaseal run -e OPENROUTER_API_KEY=openrouter/default -- hermes\n" +
			"  omaseal agent mode ask 30\n" +
			"  omaseal settings\n  omaseal agentunlock\n  omaseal doctor",
		RunE: func(cmd *cobra.Command, _ []string) error {
			activeCmd = cmd
			ui.Banner(cmd.OutOrStdout(), version, target())
			return cmd.Help()
		},
	}
	root.SetHelpCommandGroupID(groupSetup)
	root.SetCompletionCommandGroupID(groupSetup)
	root.AddGroup(
		&cobra.Group{ID: groupSecrets, Title: "Secrets"},
		&cobra.Group{ID: groupAgents, Title: "Agents"},
		&cobra.Group{ID: groupHealth, Title: "Health"},
		&cobra.Group{ID: groupSetup, Title: "Setup"},
	)

	nodes := map[string]*cobra.Command{"": root}
	for i := range cliSpecs {
		s := &cliSpecs[i]
		parentPath, name := "", s.path
		if i := strings.LastIndex(s.path, " "); i >= 0 {
			parentPath, name = s.path[:i], s.path[i+1:]
		}
		parent := nodes[parentPath]
		if parent == nil {
			panic("cli: parent of " + s.path + " not declared before it")
		}
		use := name
		if s.use != "" {
			use += " " + s.use
		}
		c := &cobra.Command{
			Use:                use,
			Short:              s.short,
			Long:               s.long,
			Example:            s.example,
			Aliases:            s.aliases,
			Hidden:             s.hidden,
			DisableFlagParsing: true, // the legacy handlers parse their own argv
			Args:               cobra.ArbitraryArgs,
			RunE:               s.runSpec,
		}
		if c.Long == "" {
			c.Long = s.short
		}
		if s.group != "" && parent == root && !s.hidden {
			c.GroupID = s.group
		}
		for _, f := range s.flags {
			name, desc, _ := strings.Cut(f, "|")
			// Declared for help only — DisableFlagParsing means cobra never
			// reads them.
			value := strings.HasSuffix(name, "=")
			name = strings.TrimSuffix(name, "=")
			switch {
			case value && len(name) == 1:
				c.Flags().StringP(name, name, "", desc)
			case value:
				c.Flags().String(name, "", desc)
			case len(name) == 1:
				c.Flags().BoolP(name, name, false, desc)
			default:
				c.Flags().Bool(name, false, desc)
			}
		}
		parent.AddCommand(c)
		nodes[s.path] = c
	}
	return root
}

// usage prints the usage of the command being run — called by the legacy
// handlers after an argument error.
func usage() {
	if activeCmd != nil {
		fmt.Fprint(os.Stderr, activeCmd.UsageString())
		return
	}
	fmt.Fprintln(os.Stderr, "Run `omaseal --help` for usage.")
}
