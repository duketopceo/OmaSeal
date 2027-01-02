# OmaSeal

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/wordmark-dark.svg">
    <img alt="OmaSeal" src="assets/brand/wordmark.svg" width="280">
  </picture>
</p>

<!-- Logo is a proposal (assets/brand/README.md); owner signs off. -->

> One keyring for your Omarchy desktop, agents, and plugins.

![OmaSeal Quickshell panel](screenshot.png)

OmaSeal stores API keys and other secrets in your system keyring —
`gnome-keyring` by default, or its own age-encrypted store
(`{"backend": "native"}`) — then gives every agent and plugin a single
`service / account` interface to get them back.

No more `.env` files, no more `~/.config/<app>/config.json` secrets, no more
copy-pasting API keys into dotfiles. Store once. Use everywhere.

## What you get

- **Quickshell panel** — browse, add, copy, and delete secrets from the bar.
- **CLI** — `set`, `get`, `del`, `list`, `resolve`, and `reveal` behind a
  user-presence gate.
- **JSON IPC** — for other Omarchy plugins to ask for secrets safely.
- **MCP server** — so Claude, Codex, Cursor, and other agents can use it.
- **1Password / Bitwarden fallback** — import and resolve when the local
  keyring does not have a secret yet.
- **macOS menu bar** — search, Touch ID reveal, and copy, with an optional
  read-only replica of the native store on a second Mac.
- **Optional features** — `omaseal features` installs the Hermes secret source
  and configures one-way Tailscale sync to read-only replicas.

## Why

Linux has had `gnome-keyring` for years. Omarchy plugins currently reinvent
storage in `~/.config/<app>/config.json`, `.env` files, or worse, commit API
keys to dotfiles. OmaSeal is the one standard interface for secrets: ask for
`service / account`, get back the secret, and never worry about where it lives.

## What it uses

- `gnome-keyring-daemon` — Secret Service backend (already on Omarchy).
- `github.com/zalando/go-keyring` — pure Go, no CGO.
- `github.com/godbus/dbus/v5` — direct D-Bus when needed.
- Optional `op` (1Password) and `bw` (Bitwarden) CLI bridges for imports and
  fallback resolution.

## Install

### From AUR (recommended on Omarchy/Arch)

```sh
yay -S omaseal-bin    # prebuilt multi-arch binary
```

(A source-build `omaseal` package is maintained in `packaging/aur/` but
not yet published to AUR.)

### From a release tarball (verified)

`install.sh` pins an immutable release tag (`OMASEAL_VERSION`, default
`v0.7.3`), verifies the tarball against a checksum embedded in the
script — it never follows `latest` — and installs all four surfaces:
the binary to `~/.local/bin`, the Omarchy plugin (QML + manifest) to
`~/.config/omarchy/plugins/io.github.duketopceo.omaseal/`, and the
lock-on-lock systemd user unit (installed inert; enable with
`systemctl --user enable --now omaseal-lockwatch`), and an Omarchy
`post-update` hook so `omarchy update` keeps the plugin on the newest
release tag automatically. After a new GitHub Release, merge the
automated packaging bump before expecting `./install.sh` to fetch that
tag:

```sh
./install.sh            # pinned tag + embedded sha256 verify
./install.sh --dry-run
```

Manual equivalent — download the tarball and checksums for your
architecture from the **same pin as `install.sh`**. A different tag has
no embedded digest in this script, so its checksum file comes only from
that same release — confirm that checksum from a source you trust before
installing:

```sh
VER=v0.7.3   # keep in sync with install.sh OMASEAL_VERSION
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)  TAR=omaseal-linux-x86_64.tar.gz ;;
  aarch64) TAR=omaseal-linux-aarch64.tar.gz ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac
curl -fsSL -O "https://github.com/duketopceo/OmaSeal/releases/download/$VER/$TAR"
curl -fsSL -O "https://github.com/duketopceo/OmaSeal/releases/download/$VER/sha256sums.txt"
sha256sum -c --ignore-missing sha256sums.txt
tar -xzf "$TAR"
install -Dm755 omaseal-linux-"$ARCH"/omaseal ~/.local/bin/omaseal
```

Releases may also carry a detached GPG signature (`sha256sums.txt.asc`).
When present, verify it too:

```sh
curl -fsSL -O "https://github.com/duketopceo/OmaSeal/releases/download/$VER/sha256sums.txt.asc"
gpg --verify sha256sums.txt.asc sha256sums.txt
```

### Build from source

```sh
cd engine
go build -o omaseal .
install -Dm755 omaseal ~/.local/bin/omaseal

# Omarchy plugin
cp -r . ~/.config/omarchy/plugins/io.github.duketopceo.omaseal
omarchy-restart-shell
```

## Update in place (verified)

Click **Check updates** or press **c** in the terminal dashboard. If a newer stable
release passes verification, review the tag and archive hash, then press
**i** or click **Install** to confirm, or **Esc** to cancel. Nothing installs on startup. Local
development builds are check-only in the dashboard.

`omaseal update` updates standalone macOS and Linux release binaries
without opening the vault. Windows and embedded app binaries are excluded.

```sh
omaseal update --check          # current vs latest + checksum pairing check
omaseal update                  # download, verify, atomically replace
omaseal update --version "$TAG" # pin a verified stable release
omaseal doctor update --json    # update availability as a doctor check
```

The release workflow requires all five CI jobs on the exact main push and
publishes only after the draft assets match local digests. The CLI resolves
the tag independently, checks that commit against main CI, and rejects old
releases without a pinned commit. Even `--force` cannot skip those gates.
Before downloading the tarball, it checks:
GitHub's API digest for the asset, GitHub's API digest for `sha256sums.txt`,
and the tarball's entry inside that checksum file. A missing digest fails
closed. The staged binary must report the release tag on `--version`, and the
installed binary must report the same version again. If the second check
fails the installer restores the old binary and preserves the older backup.
After success the last working binary is at `<path>.previous`. This is a
binary rollback, not a vault backup or migration.

## Desktop unlock requests

Run `omaseal settings` in a local terminal or choose unlock settings in
interactive `omaseal setup`. Existing installations stay manual until you
opt in. Saving settings does not open a session or change its expiry immediately.
A new idle timeout can extend an active session on the next authorized agent
operation, up to the hard limit measured from the original unlock.

1. Select **4** for a fixed 16-hour workday, or **C** for a custom duration
   such as `45 idle`. A shorter configured hard limit is respected.
2. Choose **D** for desktop or **H** for desktop plus Herdr. Confirm the
   harmless preview reached the intended devices. **M** restores manual mode.
3. Press **S**, confirm, and authenticate. Use `omaseal status` to check the
   route, idle or fixed duration, and hard limit.

In ask mode, eligible MCP reads and locked noninteractive CLI/IPC get and
resolve operations can request a shared session. The dialog does not identify
the caller. Approve only a request you expect: other agents can use the same
session, subject to the existing policy. No write is automatically retried.
Concurrent reads share a prompt. Denial suppresses automatic retries for 30
seconds. A request waits at most 90 seconds for approval; clients with shorter
timeouts may need to repeat the read. Use `omaseal requests` to inspect or
`omaseal lock` to revoke. A native vault still needs its passphrase.

In clients with shell escapes, use `! omaseal agentunlock` or
`! omaseal agent unlock` after enabling desktop prompts. The leading
`!` belongs to the client, not OmaSeal. Do not enter secrets in agent chat.

### Herdr

Choose in-app notifications in Herdr (`delivery = "herdr"` under
`[ui.toast]` in its config). Select **H** in `omaseal settings` and confirm the preview in the Herdr
session on this machine. Run these commands inside the target session:

| Command | Purpose |
|---|---|
| `omaseal herdr status` | Inspect the configured route and pending state without sending anything. |
| `omaseal herdr test` | Ask Herdr for a preview and verify its display receipt. No grant is created. |
| `omaseal herdr watch` | Keep a read-only pane showing pending requests. Ctrl+C stops it. |

The desktop prompt runs independently. A busy, rate-limited or unfocused
Herdr client gets another chance every ten seconds while the same request
is pending. A disabled client, malformed response or transport error stops
retries. A display receipt does not prove the user read the message.

Herdr relays a notice, not authorization. On a phone already connected to the
same user and host, use `omaseal agentunlock --terminal` **only in a trusted,
private, unrecorded interactive shell**, not an agent pane. This uses the
native store's masked terminal prompt. A completed unlock dismisses the
waiting request. If privacy cannot be confirmed, use the desktop. There is
no phone-only approval link, new network listener, or mobile application.

Desktop prompts use system dialogs on macOS, Zenity or graphical Pinentry
on Linux, and Windows PowerShell on Windows. Windows is
experimental: use the native backend, not D-Bus or Unix shell hooks. A
successful cross-build does not establish Windows runtime support.

## Interactive console

```sh
omaseal tui
```

A full-screen terminal console built on Bubble Tea, without adding a new
runtime. It has three panels: a filterable secret index, live doctor results,
and keyboard help. It reads metadata only — service, account, labels, usage,
rotation flags, test verdicts — and never calls `get`, so refreshing cannot
unlock the store or load a secret value into memory. Actions that change
secrets, unlock an agent session, or edit policy remain in the CLI.
Bare `omaseal` opens the console on an interactive terminal. Press `u`,
`s` or `p` to exit into unlock, settings or pending requests.

Keys: `1`/`2`/`3` or `tab` switch panels, `j`/`k` move, `/` filters, `r`
refreshes the current panel, `?` opens help, and `q` quits. `NO_COLOR=1`
renders the plain layout. On a roomy terminal the header pairs the keyhole
seal with a two-tone wordmark; smaller terminals get a compact mark or a
single line automatically.


## macOS

The engine builds on macOS. A SwiftUI menu bar app can list, search, reveal
(behind Touch ID), and copy secrets. A replica Mac can hold a read-only copy
of the native store, kept in sync from the laptop over Tailscale.

Requirements and plan:
[`docs/brainstorms/2026-11-12-macos-client-and-mini-replica-requirements.md`](docs/brainstorms/2026-11-12-macos-client-and-mini-replica-requirements.md)
and
[`docs/plans/2026-11-12-feat-macos-menubar-and-mini-replica-plan.md`](docs/plans/2026-11-12-feat-macos-menubar-and-mini-replica-plan.md).
Configure sync with `omaseal features enable tailscale-sync --role replica` on
the Mac and `--role primary --hosts <mac>` on the Linux writer; the manual
steps remain in [`contrib/sync/README.md`](contrib/sync/README.md).
Menu bar build notes are in [`macos/README.md`](macos/README.md).

### Engine

```sh
cd engine
go build -o omaseal .
# install somewhere on PATH, for example:
install -m 755 omaseal ~/.local/bin/omaseal
```

The native store (`{"backend": "native"}`) is the default on macOS and
is the backend that supports multi-recipient encryption and replica
mode. An opt-in `{"backend": "keychain"}` keeps items in that same
`store.json` and holds only the passphrase-wrapped age identity in the
system credential store — the login Keychain on macOS, Windows
Credential Manager (DPAPI-protected, per user) on Windows. The backend
is never the default. A replica
(`"replica": true` or `OMASEAL_REPLICA=1`) always uses the native file
store and ignores a Keychain config — the replica syncs `store.json`,
and the replica's identity stays in `identity.age`.

### Menu bar app

```sh
cd macos
swift test
make app          # produces dist/OmaSealBar.app
open dist/OmaSealBar.app
```

The app shells out to `omaseal` on `PATH` (including `/opt/homebrew/bin`
and `/usr/local/bin`). Reveal and Copy require Touch ID, or the device
password. Copied values clear from the clipboard after 30 seconds.

### Replica Mac read-only copy

The laptop stays the only writer. The replica decrypts a copied `store.json`
with its own age key and refuses writes (`replica: true` or
`OMASEAL_REPLICA=1`). The replica engine must be at least as new as the
laptop's: after store format 2 (versioned secrets), an older binary fails
closed on a copied `store.json` — it will not read or rewrite it.

1. On the replica Mac, install the engine as above, then print its public key:

   ```sh
   omaseal recipients local
   ```

2. On the laptop, add that key (presence-gated; this re-encrypts every
   item):

   ```sh
   omaseal recipients add age1example... --name replica
   ```

3. Turn on the laptop push and the replica launchd check, following
   [`contrib/sync/README.md`](contrib/sync/README.md). Set
   `OMASEAL_REPLICA_HOST` to the replica's SSH host (for example
   `replica-host`); there is no default. Sync copies only `store.json`.
   It never copies `identity.age`, `identity.pub`, `store.lock`, or
   `recipients.json`.

## Onboarding

```sh
omaseal doctor          # check the environment (optional extras warn, never fail)
omaseal setup           # guided onboarding: doctor + wire detected agents
omaseal setup --yes     # non-interactive: auto-wire every detected agent
omaseal selftest        # set/get/delete round-trip against the live keyring
omaseal mcp status      # which agents are detected and already wired
omaseal agent mode <open|ask|lock> [min] [--ungated]  # set agent/MCP trust mode
omaseal agent unlock                      # presence-gated unlock for ask mode
                                          # (an interactive native-store unlock
                                          # also mints one — CLI get or the
                                          # panel field, per agent policy)
omaseal agent unlock --passphrase-stdin   # native backend: passphrase piped on
                                          # stdin; verified cryptographically —
                                          # no dialog needed (panels, launchers)
omaseal agent lock                        # revoke agent session
omaseal agent status                      # show agent policy and session
omaseal agent keepalive on                # session renews on activity, lapses
                                          # after <min> minutes idle (ask mode)
omaseal agent primary claude              # set your main agent
omaseal agent defaults claude devin       # assign default agents to auto-wire
```

See [`docs/onboarding.md`](docs/onboarding.md) for wiring OmaSeal into agents and other Omarchy apps.

## Optional features

`omaseal setup` and `omaseal doctor` surface optional capabilities without
requiring them. Configure or inspect them directly:

```sh
omaseal features                          # list the catalog
omaseal features status hermes --json     # metadata only; never reads secrets
omaseal features enable hermes --env OPENROUTER_API_KEY=openrouter/default
omaseal features enable tailscale-sync --role replica
omaseal features enable tailscale-sync --role primary --hosts replica-b,replica-c
omaseal features disable tailscale-sync   # stops sync; recipients stay registered
```

Hermes setup requires an existing `$HERMES_HOME` or `~/.hermes` with a
`config.yaml`. It installs the embedded plugin, enables it, and merges your
`ENV_VAR -> OmaSeal ref` mappings while preserving unrelated YAML and comments.
Re-running updates managed files and merges new mappings. Hermes setup works
on Linux and macOS; run `omaseal features enable hermes --help` for flags.

Tailscale sync is one-way: a Linux primary pushes only the encrypted
`store.json` to read-only replicas on Linux or macOS. Replica setup turns on
replica mode, creates the local identity when run in a terminal, and prints the
public key. Primary setup validates every replica is read-only over Tailscale
SSH before registering it, then installs the sync script and systemd user
units. It never copies identities or recipient files.

Once a machine is a replica, the primary's pushes replace its `store.json`
(the one before is kept as `store.json.prev`). Replica setup therefore refuses
a store that holds items unless you pass `--replace-existing-store`, which
saves a private backup first. SSH to a replica must already trust its host
key. See
[`contrib/sync/README.md`](contrib/sync/README.md) for requirements and the
manual fallback.

## CLI

![omaseal demo](docs/demo/omaseal.gif)

`omaseal --help` shows the whole tree, grouped. The short version:

| Group | Commands |
| --- | --- |
| Secrets | `set` (`--ask` for a popup), `get` (`--reveal` gated, `--resolve` via 1Password/Bitwarden), `ls`, `rm`, `run`, `sudo`, `flag`/`unflag` (rotation marks), `label`/`test` (API-key health checks) |
| Agents | `agent mode\|unlock\|lock\|status\|keepalive\|primary\|defaults`, `mcp serve\|install\|status`, `policy show\|init\|check\|path\|audit\|apply` |
| Health | `doctor` (`doctor setup\|selftest\|ping\|update`), `update` (`--check`, `--version`, `--force`), `tui`, `stats`, `logs` (`verify`, `seal`) |
| Setup | `features list\|status\|enable\|disable`, `import 1password\|bitwarden\|secretservice`, `keyring status\|migrate`, `provider serve\|status\|enable\|disable` |

Every earlier name still works as a hidden alias for one release —
`list`, `del`, `delete`, `reveal`, `resolve`, `ask-save`, `manifest`, `robots`,
`analytics`, `setup`, `selftest`, `ping`, `migrate`, `mcp install-all`,
`mcp install-detected`, `version`, `-v` — and `ipc`, `jev` and `clipclear` stay
as hidden plumbing. Scripts, the Quickshell panel and MCP clients keep working
unchanged.

Output rules: secret values are always printed raw to stdout, never decorated.
Pretty output (status marks, tables, the banner, confirm prompts) appears only
on an interactive terminal; anything piped, redirected or captured gets the same
plain text as before, and `--json`, `ipc` and MCP stdio are never touched. On a
terminal the log lines that used to mirror to stderr are left to the log file
(`OMASEAL_LOG_STDERR=1` brings them back). `NO_COLOR` and `TERM=dumb` switch
colour off. Confirmations default to **No**; `-y`/`--yes` skips them.

One note on `omaseal test`: it is the only OmaSeal feature that makes
outbound network requests. It runs when you invoke it, or automatically right
after saving a new value for an already-labeled API key. The labeled key
is read in-process and sent once to that provider's pinned check endpoint (e.g.
`openrouter.ai`, `api.github.com`); nothing else is transmitted and only the
verdict is stored. Cloudflare global-key tests are the one exception: they
also send `X-Auth-Email`, taken from the `cf_email` label or the item's
account field — account metadata leaves the machine in that header. The
destination hostname is still TLS-visible as SNI, so
your network can see *that* a provider was contacted — never the key itself.
Ambient `HTTP_PROXY`/`HTTPS_PROXY` are ignored on purpose so a hostile
middlebox cannot sit under an Authorization-bearing request; to route tests
through a proxy, set `OMASEAL_PROXY` explicitly.

A valid verdict stays current for 7 days, capped by any shorter provider
`key_expiry`. An unreachable result stays current for the larger of 5 minutes
and its retry hint; an invalid result stays actionable until the value or label
changes. `expires_at` and `stale` appear on test results and as
`last_test_expires_at` / `last_test_stale` in list metadata. Nothing is
deleted automatically: `omaseal test --all --stale` rechecks only untested or
expired keys (and skips invalid ones), while `omaseal doctor` reports counts
for labeled keys without decrypting the store or making requests.


```sh
# Store (secret is read from a hidden prompt or a file; never pass it as an argument)
omaseal set openrouter default

# Popup store (for agents: a masked OS dialog collects the value — the
# caller only learns whether it saved, never the secret itself)
omaseal set --ask openrouter default

# Retrieve (fast, local-only)
omaseal get openrouter default

# Retrieve behind a user-presence gate (fingerprint, else GUI confirm)
omaseal get --reveal openrouter default

# Resolve: local → 1Password → Bitwarden → prompt, with local caching
omaseal get --resolve openrouter default

# Launch a command with secrets injected into its env (no values in config)
omaseal run -e GITHUB_PERSONAL_ACCESS_TOKEN=github/token -- npx -y @modelcontextprotocol/server-github

# Feed your sudo password to a command — only after a presence check
omaseal sudo -- apt update

# Delete
omaseal rm openrouter default

# Flag a secret for rotation (leaked into a log/file/transcript). Reads keep
# working but warn; `set` of a new value clears the flag.
omaseal flag openrouter default "token printed in agent transcript"
omaseal unflag openrouter default

# Label an API key and check it against its provider — saving a labeled key
# also validates it immediately (see the note above).
omaseal label openrouter default --type api-key --provider openrouter
omaseal test openrouter default          # exit 0 valid / 1 invalid / 2 could-not-test
omaseal test --all --json                # sweep every labeled key, NDJSON progress
omaseal test --all --stale               # only never-tested or expired keys
omaseal label --suggest                  # propose providers by key prefix; --apply writes

# List metadata (no secrets)
omaseal ls
omaseal ls openrouter --json

# Import from another vault
omaseal import 1password pace-dev
omaseal import bitwarden

# Re-encrypt a plaintext (empty-password) keyring at rest
omaseal keyring status
omaseal keyring migrate [--dry-run] [--delete-old] [-y]

# Copy every Secret Service item into the native store (idempotent, source untouched)
omaseal import secretservice [--dry-run] [-y]

# Serve org.freedesktop.secrets yourself — OmaSeal becomes the system keyring
# (every libsecret client: gh, VS Code, copilot, docker credential helpers)
omaseal provider status     # who owns the name + whether activation is installed
omaseal provider enable     # install the D-Bus activation shadow + systemd unit
omaseal provider disable    # stop the daemon, remove activation, restore the OS provider
omaseal provider serve      # foreground serve (usually started by bus activation)

# Usage analytics — what accessed which secrets, and when
omaseal stats [--json]

# Everywhere <service> <account> works, an omaseal:// reference works too
omaseal get omaseal://openrouter/default
omaseal get --resolve omaseal://browseros/openrouter-work/apiKey

# IPC for other plugins
omaseal ipc resolve '{"service":"openrouter","account":"default"}'
omaseal ipc set '{"service":"myapp","account":"api"}' < secret.txt

# Audit log — hash-chained, tamper-evident
omaseal logs                       # recent lines
omaseal logs verify                # check the chain
omaseal logs seal ~/seals.log      # anchor today's head somewhere off the state dir
omaseal logs verify --anchor ~/seals.log   # prove sealed history is still intact

# MCP stdio server for agents
omaseal mcp serve
```

## Quickshell panel

A `BarWidget` and `Panel` are included:

- Click the **O** in the bar.
- Browse stored secrets; `/` focuses the Keychain-style search field.
- `+ Add` creates a new `service / account / secret`.
- The copy button runs `reveal` and uses `wl-copy` with a 30-second clear.
- The agent trust mode (`open` / `ask` / `lock`) is shown in the header with
  an Unlock button when a session is required, the session expiry time while
  unlocked, a `·KA` marker when keep-alive is on, and the presence mechanism
  the unlock gate will use (fingerprint, GUI confirm, or ungated).
- `r` refreshes; `a` toggles the add form.

## BrowserOS (deferred)

BrowserOS integration is planned for a follow-up `omarchy-browser` PR and is not
available in this release. When implemented, BrowserOS will be able to store
provider API keys in OmaSeal, keep only an `omaseal://` reference, and resolve
the real secret just before each outbound LLM request.

See [`docs/integrations/browseros.md`](docs/integrations/browseros.md) for the
planned service/account convention and fail-closed troubleshooting guidance,
and [`docs/namespaces.md`](docs/namespaces.md) for the shared namespace rules
and `omaseal://` reference grammar every consumer should follow.

## Security model

- Secrets live in the Secret Service default/login collection, encrypted at
  rest by `gnome-keyring` — *when the keyring has a password*. On
  display-manager autologin setups no password reaches `pam_gnome_keyring`,
  leaving an empty-password keyring whose `.keyring` file is plaintext.
  `omaseal doctor` detects this (`keyring-encryption` check); fix it with
  `omaseal keyring migrate`, which re-stores everything into an encrypted
  `login` keyring via the Secret Service API — the daemon prompts for the
  new password itself (use your login password so PAM auto-unlocks), and
  `--delete-old` removes the plaintext file after verification.
- OmaSeal only ever sees secrets in memory; it never writes them to files,
  logs, argv, or persists them in the panel state. The secret is held only by
  the active input field until `set` completes and is then cleared.
- `list` returns metadata only.
- `reveal` and `agent unlock` share a user-presence gate: on macOS, Touch ID
  or the login password via the `omaseal-presence` helper shipped with the
  menu-bar app (see `macos/README.md`; SSH sessions cannot show the prompt,
  so remote unlock uses `agent unlock --passphrase-stdin`; Macs can drop
  `--ungated` with `omaseal agent mode ask`); on Linux, fingerprint via
  `fprintd` when a reader is enrolled, else a GUI confirm dialog (pinentry or
  zenity) when a graphical session and prompter exist. When neither is
  available the gate **fails closed** — `reveal`/`unlock` refuse until you
  enroll a fingerprint or install a GUI prompter. The deliberate opt-out
  for unlock-only is `omaseal agent mode ask --ungated` — itself
  presence-gated, and never honored by policy-writing surfaces. (`open`
  mode skips `agent unlock` but `reveal` still gates.) The calling
  process's stdin is never consulted for *confirmation*, so an
  MCP-connected agent cannot click its own unlock dialog. On the native
  backend `agent unlock --passphrase-stdin` instead takes the store
  passphrase on stdin and verifies it cryptographically — knowledge of the
  passphrase is itself a stronger presence proof than a dialog click, so
  no separate confirmation runs and a wrong guess writes no session.
- The same presence gate protects every action that loosens the security
  posture: `agent mode` changes to a weaker mode (including `--ungated`),
  `manifest init --force` overwrites, `manifest apply` expansions, and
  `jev enable`. Each fails closed when no fingerprint or GUI prompter can
  run — a typed `y` on a pty is forgeable (`script`, `expect`), so it is
  never treated as presence. Headless machines opt out at the filesystem
  level: edit `~/.config/omaseal/agent.json` or remove `ai-manifest.txt`
  before regenerating it.
- The audit log is **hash-chained**: every line in `omaseal.log` carries
  `chain=<sha256(prev‖line)>`, so edits or deletions of past lines break
  `omaseal logs verify`. Honest limit: a same-uid attacker who understands
  the format can recompute a forged chain — there is no secret to stop them.
  That is what `omaseal logs seal <file>` is for: seal the chain head to an
  anchor file outside the state dir (a synced repo, another machine), and
  `logs verify --anchor <file>` proves every sealed head is still present
  in the surviving chain — a rewritten history fails outright.
- **Backend selection (opt-in):** `~/.config/omaseal/config.json` accepts
  `{"backend": "native"}` to switch storage from gnome-keyring to the
  age-encrypted native store (design: `docs/design/native-store.md`).
  `set`/`del`/`list` work while locked — writes encrypt to a public key —
  and `get` prompts once per session window in a terminal, then reuses a
  tmpfs session identity (dies at logout, cleared by `agent lock`). A wrong
  passphrase is a failed read, never a write — a failed unlock cannot
  re-key the store. `secretservice` remains the default; the native store
  keeps its own items under `$XDG_STATE_HOME/omaseal/native/` — nothing
  moves automatically, but `omaseal migrate` bulk-copies the whole login
  collection idempotently and never modifies the source keyring.
  Additional machines can decrypt a copy of the store: `omaseal recipients
  add age1example... --name replica` (presence-gated; re-encrypts every secret to
  the local identity plus the new key). `omaseal recipients local` prints
  this machine's public key. A `"replica": true` config (or
  `OMASEAL_REPLICA=1`) makes the instance read-only — `set`/`del`/`import`
  /`migrate` refuse with `code=replica_readonly`, while `get` and `list`
  still work. Sync only `$XDG_STATE_HOME/omaseal/native/store.json`; never
  the machine-local `identity.age` / `identity.pub`.
- `omaseal sudo` feeds your sudo password to `sudo -S` — strictly a local
  CLI verb (never an MCP/IPC surface). Every attempt requires the strict
  presence gate plus a rate limit (single-pending lock, 5 attempts per
  10 min, 10 s minimum interval — denied/expired prompts count too, so
  prompt-flooding burns budget). Each attempt is logged (`sudo:` lines in
  `omaseal.log`); headless alternative is just running `sudo` yourself.
- `ai-manifest.txt` + agent mode govern the **agent (MCP) channel only**.
  `omaseal get`, `omaseal run`, `omaseal resolve`, and `omaseal ipc` skip the
  policy checks on purpose — the user who can run them already holds the
  keys. Concretely: `omaseal ipc get` carries no session or manifest check,
  and `omaseal run -e "X=sudo/$USER" -- env` reads the sudo secret
  without the `sudo` verb's presence gate or rate limit. A DENY is a
  boundary for wired agents, not confinement: a same-uid process that
  ignores OmaSeal's interfaces can exec the ungated lanes, write the
  policy/session files (`echo $((2**31)) > $XDG_RUNTIME_DIR/omaseal/session`
  is a permanent unlock), or talk to Secret Service directly. Real
  isolation needs agents at a different uid or in a sandbox; see ROADMAP.
- `resolve` falls back to `op` / `bw`, but always caches the result locally so
  the secret is not re-requested from the external vault. Provider misses and
  the `op` availability probe are themselves cached briefly (misses ~60s), so
  pollers don't spawn external CLIs on every tick — scripts and status checks
  that only want the local store should use `get` instead of `resolve`.
- `manifest audit` lints the agent-access manifest fully locally — no network.
- Jev (optional, off by default) may send keyring *metadata* — service/account
  names, access counts, manifest rules, never secret values — to OpenRouter,
  and only after `omaseal jev enable`. See "Manifest audit + Jev" below.
- When `resolve` needs to prompt, it uses the TTY when one exists; in a
  graphical session with no TTY it opens a masked pinentry or zenity dialog
  instead. `OMASEAL_GUI_PROMPT=pinentry|zenity|off` controls the prompter;
  `omaseal doctor` reports which one is effective.

## Agent / MCP

```sh
omaseal mcp install-detected   # wire every agent found on this machine
omaseal mcp status             # see detected / installed / config path per agent
omaseal mcp install claude     # or wire one agent by name
```

Supported agents and the config each one actually reads:

| Agent | User config | Project config (`--dir`) |
| --- | --- | --- |
| `claude` | `~/.claude.json` | `.mcp.json` |
| `codex` | `~/.codex/config.toml` | `.codex/config.toml` |
| `cursor` | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| `devin` | `~/.config/devin/mcp_config.json` | `.devin/mcp_config.json` |
| `opencode` | `~/.config/opencode/opencode.json` | `opencode.json` |
| `agy` (`antigravity`) | `~/.agy/mcp.json` | `.agy/mcp.json` |
| `hermes` | `~/.hermes/config.yaml` (`mcp_servers:`) | — (Hermes has no repo-local MCP config) |

Existing servers and unrelated top-level keys are preserved; `mcp install`
only adds or replaces the `omaseal` entry. Hermes reads MCP servers from the
`mcp_servers:` mapping in `~/.hermes/config.yaml` and does **not** load
`~/.hermes/mcp.json`; `mcp install hermes` edits that mapping in place and
leaves comments and every other setting untouched.

Tools: `omaseal_get`, `omaseal_resolve`, `omaseal_set`,
`omaseal_ask_save`, `omaseal_delete`, `omaseal_list`. The server also returns `instructions` at
`initialize` time, so connected agents automatically know to resolve secrets
through OmaSeal instead of asking for pastes or reading `.env` files.

To feed secrets to *other* MCP servers without putting values in config
files, wrap them in `omaseal run` — it works in every harness that takes a
`command`. Per-harness details: [docs/harness-fit.md](docs/harness-fit.md).

### One unlock, SSH, and screen lock

One unlock covers everything: typing the passphrase in the panel, at a
`get` prompt, or in `omaseal agent unlock` opens the store and (in ask
mode) the agent session under one expiry, so agents stop hitting
`locked` once you have unlocked.

Only one passphrase prompt is open at a time. Another unlock that arrives
meanwhile says it is waiting (on stderr, or in the log for the provider).
A request blocked behind another prompt gives up after a minute with
`unlock_pending`, unless the store was unlocked meanwhile. Apps that join
the provider's own open dialog share its result, so they wait until that
dialog ends, up to five minutes. Answer or cancel the open prompt, then
retry. A terminal prompt nobody answers times out after two minutes with
`unlock_timeout` and stops blocking other unlocks.

From an SSH or headless shell that lacks `XDG_RUNTIME_DIR` /
`DBUS_SESSION_BUS_ADDRESS`, OmaSeal falls back to your own
`/run/user/<uid>` and its bus socket, so it sees the session the desktop
unlocked. When no login session is reachable, calls fail with
`session_unreachable` rather than `locked`; run from the desktop session
or `export XDG_RUNTIME_DIR=/run/user/$(id -u)`. `omaseal doctor` shows
which source it used.

The lock watcher relocks on screen lock and sleep. For headless runs on a
closed laptop that locks without sleeping, set
`"keep_unlocked_on_screen_lock": true` in `~/.config/omaseal/config.json`:
screen lock then leaves sessions alone (sleep still relocks). Trade-off:
a closed or stolen laptop that is locked but awake stays unlocked until
the session timer ends. Default off.

## Manifest audit + Jev (optional)

`omaseal manifest audit` lints `ai-manifest.txt` against the live keyring —
dead rules, uncovered items, stale secrets, advisories. Fully local, no
network, no key needed; the unfiltered inventory is used so a bad DENY rule
cannot hide evidence of itself.

`omaseal manifest audit --proposal <path>` writes a JSON proposal of safe
changes (dead-rule removals). `omaseal manifest apply <path>` renders the
parsed changes and applies them after human confirmation — it refuses
anything governing `openrouter/*` (the credential path Jev itself uses) and
requires per-item confirmation for capability-expanding changes. Headless
use: `apply --yes` applies only non-expanding changes and lists skipped
expansions; a non-TTY invocation **without** `--yes` refuses to apply
entirely. Apply is a CLI-only surface; no agent or MCP tool can reach it.

Jev is an optional decision layer on top, **disabled by default**:

- `omaseal jev status|enable|disable` controls it. Setup offers it once —
  only when an `openrouter/*` item exists — and a decline is remembered.
- While disabled, nothing Jev-related runs or touches the network.
- When enabled, the `contrib/omaseal-jev-audit` companion may send keyring
  *metadata* (service/account names, access counts, manifest rules — never
  secret values) to OpenRouter for a per-finding recommendation and
  confidence, then writes a proposal for the same human-gated apply.
- Jev proposes; only a human applies. Nothing is ever auto-applied.

To try it: `omaseal jev enable`, install the companion
(`install -Dm755 contrib/omaseal-jev-audit ~/.local/bin/`), then run
`omaseal-jev-audit` after an audit.

## License

MIT
