---
title: "fix: One unlock unblocks agents (v0.7.1) - Plan"
type: fix
date: 2026-11-29
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
---

# fix: One unlock unblocks agents (v0.7.1) - Plan

## Goal Capsule

- Objective: after the owner types their passphrase once (panel, CLI prompt, or `omaseal agent unlock`), agents running as the same user, including from SSH or headless shells, can read ASK secrets until the session timer ends (or, by default, until the screen locks or the machine sleeps; with `keep_unlocked_on_screen_lock` set, only sleep or the timer ends it), and when they cannot, the error they get names the real cause instead of `locked`.
- Means: unify the unlock entry points on one passphrase-verified path (KTD1, KTD2), recover the login session's runtime dir and bus when the environment lacks them (KTD3), add a distinct `session_unreachable` code (KTD4), and an opt-in setting that skips the screen-lock relock (KTD5).
- Authority: owner's request of 2026-11-29 and the settled decisions below; this plan; then existing code conventions.
- Stop conditions: evidence that a settled decision cannot work; any change that would let a passphrase travel over MCP or let mode `lock` prompt.
- Execution profile: one branch, one PR, small units, Go tests through existing seams (`t.Setenv`, `agentNow`, `newNativeStoreAt`, injected prompt funcs, package-level vars). No real store, bus, or credential reads in tests.
- Finish and ship: `lfg` ships the PR; release tag v0.7.1 and the pins bump happen after merge, outside this plan.

## Product Contract

### Summary

The owner unlocks OmaSeal and expects agents to stop asking them to run commands. Three gaps break that today: some unlock paths open only one of the two locks (store, agent session); a shell without `XDG_RUNTIME_DIR` / `DBUS_SESSION_BUS_ADDRESS` cannot see the desktop session's unlock and reports `locked`; and the lock-on-lock watcher relocks on screen lock, which ends headless runs on a closed laptop.

### Problem Frame

- The store session (native: tmpfs `native-session.*` files in the agent runtime dir) and the agent session (`agent-session` expiry file) are separate. `engine/agent.go` `UnlockAgent` already unlocks both for ask mode on the native backend, and `ensureIdentity`'s CLI prompt mints the agent session (`mintAgentSessionIfAsk`). Gaps: with mode `open`, `UnlockAgent` returns "unlock is not needed" before touching the store, so the panel's passphrase leaves the native store locked; on the `secretservice` backend `agent unlock` never unlocks the keyring collection.
- `agentRuntimeDir()` falls back to `/tmp/omaseal-<uid>` when `XDG_RUNTIME_DIR` is unset. A shell over SSH without that variable looks in the wrong directory, finds no session, and `ensureIdentity` returns `locked`. The bus address has the same problem for the `secretservice` backend and for doctor's provider checks.
- `omaseal agent watch` (`engine/lockwatch*.go`) and the provider daemon's watch (`engine/svclock.go`) relock on both screen lock and sleep. On a laptop whose lid action is lock rather than suspend, a closed lid ends every agent session.

### Requirements

One unlock
- R1. A successful passphrase unlock through `omaseal agent unlock` (TTY prompt, GUI prompt, or `--passphrase-stdin` from the panel) opens the native store session in every agent mode except `lock`, and opens the agent session when mode is `ask`, both with the single expiry from `unlockExpiryAt`.
- R2. A successful CLI store unlock (the `ensureIdentity` prompt inside `get`/`list`) keeps opening the agent session in ask mode with the same expiry (existing behavior, now covered by a test).
- R3. On the `secretservice` backend, `omaseal agent unlock` also unlocks the keyring login collection after the presence check passes; a failure there is a warning, not a failed agent unlock.
- R4. Mode `lock` still refuses `agent unlock` without prompting; no MCP tool accepts or triggers a passphrase.

Headless and SSH
- R5. When `XDG_RUNTIME_DIR` is unset, the engine uses `/run/user/<uid>` if it exists, is a directory owned by the current user, and is not group- or world-writable.
- R6. When `DBUS_SESSION_BUS_ADDRESS` is unset, the engine uses `unix:path=<runtime dir>/bus` if that path exists, is a socket, and is owned by the current user.
- R7. When neither the environment nor the fallback yields the login session's runtime dir, a read that finds the native store locked returns code `session_unreachable` with a message that the login session's runtime dir is not reachable from this shell, never `locked`. When the `secretservice` backend cannot reach a session bus, the code is also `session_unreachable`.
- R8. `omaseal doctor` reports where the runtime dir and session bus came from (environment, login-session fallback, or unreachable).
- R9. The MCP server instructions tell agents what `session_unreachable` means and that one unlock covers both locks.

Screen lock
- R10. A new config setting `keep_unlocked_on_screen_lock` (default false) makes both lock watchers skip the relock on a screen-lock event; sleep/suspend still relocks; the session timer still applies.
- R11. Docs state the trade-off: with the setting on, a closed or stolen laptop that is locked but not asleep stays unlocked until the session timer ends.

### Acceptance Examples

- AE1. Mode `open`, native backend, panel unlock with the right passphrase: native session files exist with expiry `unlockExpiryAt(now)`; no agent-session file is required; a following `get` decrypts without prompting.
- AE2. Mode `ask`, `XDG_RUNTIME_DIR` unset, `/run/user/<uid>` present and owned: `get` finds the session the desktop seeded and succeeds.
- AE3. Mode ask or open, `XDG_RUNTIME_DIR` unset, no usable `/run/user/<uid>`, store locked: `get` fails with `session_unreachable`, not `locked`, and the notify-locked hook does not fire.
- AE4. `keep_unlocked_on_screen_lock: true`, Linux `Session.Lock` signal: sessions stay; `PrepareForSleep(true)`: sessions are wiped.

### Scope Boundaries

- Not in this release: inject mode (`omaseal_run`), unlock-on-demand prompts, client-aware waits, and the other PR #94 units.
- The provider daemon's prompt-derived unlock (`unlockViaPrompt`) stays memory-only per its existing KTD2; it does not arm agents. It is triggered by third-party Secret Service clients, not by the owner unlocking OmaSeal.
- No change to the default behavior of either lock watcher.
- No CHANGELOG file is created (the repo keeps none); release notes come from the release workflow.

## Planning Contract

### Key Technical Decisions

- KTD1. One passphrase path for the native store in `UnlockAgent`: run the store unlock before the mode `open` early return, so `open` and `ask` both reach `ns.unlockIdentity(pass, expiry)`; write the agent session only in ask mode. Mode `lock` keeps its early refusal before any prompt. Governs R1, R4. (session-settled: user-directed — chosen over keeping two independent unlocks: the owner expects one password to unblock agents.)
- KTD2. Secret Service backend: in both `open` and `ask` modes (mode `lock` still refuses first), after the presence gate and after the agent-session write when one is made, `UnlockAgent` calls the existing `keyringStore()` (which unlocks the login collection with its prompt timeout) when `currentStore` is `ssStore`; an error prints a warning naming the code and leaves the agent session in place. Governs R3.
- KTD3. Session environment recovery runs once at startup in `main` (before `selectStore`), in a new `engine/sessionenv.go`: if `XDG_RUNTIME_DIR` is empty and `/run/user/<uid>` passes the ownership and mode checks, set it; then if `DBUS_SESSION_BUS_ADDRESS` is empty and `<runtime>/bus` is a user-owned socket, set it. Setting the process environment, rather than threading paths through call sites, fixes `agentRuntimeDir`, `svcConnect`, godbus's `SessionBus` used by the secretservice backend, and child processes in one place. The base path (`/run/user`) and uid lookup are package vars so tests point them at a temp dir. The result is recorded in a package-level `sessionEnvState` (source per variable: env, fallback, unreachable) for doctor and for KTD4. Governs R5, R6, R8. (session-settled: user-directed — chosen over reporting `locked` for an unreachable session: it misleads agents into asking the owner to unlock an unlocked store.) The `XDG_RUNTIME_DIR` half extends the brief's bus-only wording: the native backend reads its session from the runtime dir, not the bus, and the owner's verified workaround exported both variables.
- KTD4. `session_unreachable` is a new error code. `ensureIdentity` (and the matching locked return in `engine/nativerecipients.go`) returns it in place of `locked` when `sessionEnvState` says the runtime dir is unreachable (`XDG_RUNTIME_DIR` unset and no fallback). The same rule applies to both `agent_unauthorized` return sites, `CheckAgentOperation`'s ask-mode return in `engine/agent.go` and the manifest-ASK return in `engine/mcp.go`, because in ask mode the agent-session gate runs before the store is touched and would otherwise misdirect agents first. `keyringError` maps a missing-bus connect failure to it when `sessionEnvState` says the bus is unreachable. `maybeNotifyLocked` ignores it (it is not a lock). `svcErrFrom` maps it to the generic failed error. Hint text: run from the desktop session, or export `XDG_RUNTIME_DIR=/run/user/$(id -u)`. Governs R7.
- KTD5. `keep_unlocked_on_screen_lock` lives in `config.json` (`omasealConfig`, `omitempty`), next to the other non-policy settings. Both watchers classify each event as screen lock or sleep: `agentWatch`'s `onLock` gains a kind, and `svclock.go`'s `Session.Lock` branch checks the setting before `relockForSuspend`. The setting is read at event time, so a config edit takes effect without restarting the watcher. Governs R10, R11. (session-settled: user-directed — chosen over changing the default or removing the watcher: keep today's behavior for anyone who does not opt in.)
- KTD6. MCP instructions: replace the single `agent_unauthorized` sentence with guidance for `agent_unauthorized` and `locked` (ask the user to unlock once, via the panel or `omaseal agent unlock`; that one unlock covers the store and agents) and `session_unreachable` (the shell cannot reach the login session; ask the user to run from the desktop session or export `XDG_RUNTIME_DIR`; do not ask them to unlock). Update `engine/mcphermes.go` if it carries a copy, and any instruction-string tests. Governs R9. (session-settled: user-directed — chosen over leaving instructions stale: agents act on them.)

### Assumptions

- The owner's backend is native (the error string `store locked` comes only from `engine/nativestore.go`), so R5 is the fix that matters for their SSH case; R6 matters for the `secretservice` backend and doctor.
- "Login" unlock in the request means the `omaseal agent unlock` path that the shipped login unit runs; no separate PAM path exists in this repo.

### Sequencing

U1 (session env) first: U2's error code depends on its state. U3 and U4 are independent of each other. U5 (docs, MCP text) last.

## Implementation Units

### U1. Recover the login session environment

- Goal: shells without `XDG_RUNTIME_DIR` / `DBUS_SESSION_BUS_ADDRESS` find the desktop session's runtime dir and bus.
- Requirements: R5, R6, R8.
- Files: `engine/sessionenv.go` (new), `engine/sessionenv_test.go` (new), `engine/main.go` (call at startup), `engine/doctor.go` (new `checkSessionEnv`, added to `doctorChecks`), `engine/doctor_test.go`.
- Approach: per KTD3. Ownership via `os.Lstat` + `syscall.Stat_t.Uid`; refuse symlinks, non-owned paths, group/world-writable dirs. Never overwrite a set variable. Doctor message forms: `runtime dir: env`, `runtime dir: login-session fallback`, `runtime dir: unreachable (XDG_RUNTIME_DIR unset, no usable /run/user/<uid>)`; same for bus. Unreachable is a warning (optional check), not a failure.
- Test scenarios: env already set, left alone; unset with a valid owned dir, set and state=fallback; dir missing, state=unreachable; dir group-writable, refused; dir is a symlink, refused; bus unset with an owned socket in the runtime dir, set; bus path is a regular file, refused; bus env set, untouched; doctor reports each state.
- Verification: `cd engine && go test -run 'SessionEnv|Doctor' ./...`.

### U2. `session_unreachable` instead of `locked`

- Goal: a locked read from an unreachable session says so.
- Requirements: R7.
- Files: `engine/nativestore.go`, `engine/nativerecipients.go`, `engine/agent.go` (`CheckAgentOperation`), `engine/mcp.go` (manifest-ASK return), `engine/keyring.go`, `engine/notifylock.go` (no change expected; covered by test), `engine/svcerrors.go`, `engine/nativestore_test.go`, `engine/notifylock_test.go`.
- Approach: per KTD4; one helper (e.g. `lockedOrUnreachable()`) builds the error so both native call sites agree.
- Test scenarios: state unreachable + no session, `get` returns `session_unreachable` in mode open; ask mode + state unreachable + no agent session, `CheckAgentOperation` and the MCP manifest-ASK path return `session_unreachable`, not `agent_unauthorized`; ask mode + state env + no agent session, still `agent_unauthorized`; state env/fallback + no session, still `locked`; in-memory or live session wins regardless of state; notify hook not fired for `session_unreachable`; `svcErrFrom` maps it to failed; secretservice connect failure with bus unreachable maps to `session_unreachable`.
- Verification: `cd engine && go test -run 'Native|Notify|SvcErr|Keyring' ./...`.

### U3. One unlock in `agent unlock`

- Goal: the panel or CLI unlock opens the store in open and ask modes; secretservice `agent unlock` also unlocks the keyring.
- Requirements: R1, R2, R3, R4.
- Files: `engine/agent.go`, `engine/agent_test.go`, `engine/session_window_test.go`.
- Approach: per KTD1 and KTD2. Keep output lines stable where tests pin them; in open mode print that the store is unlocked for the window and that agent mode needs no session. Keep the `--passphrase-stdin` rollback (clear native session if the agent-session write fails).
- Test scenarios: open mode + `--passphrase-stdin` + correct passphrase, native session seeded with `unlockExpiryAt`, no agent session written; open mode + wrong passphrase, error and nothing seeded; ask mode unchanged (both sessions, same expiry); lock mode refuses before reading stdin; CLI `ensureIdentity` prompt in ask mode mints the agent session with the same expiry (R2); secretservice backend calls the keyring unlock seam after the session write in ask mode and after the presence check in open mode, and a failure there warns without failing.
- Verification: `cd engine && go test -run 'Agent|Unlock|SessionWindow' ./...`.

### U4. Opt-in: keep unlocked on screen lock

- Goal: a closed laptop that locks but does not sleep keeps agent sessions until the timer ends, when the owner opts in.
- Requirements: R10.
- Files: `engine/config.go`, `engine/lockwatch.go`, `engine/lockwatch_linux.go`, `engine/lockwatch_darwin.go`, `engine/svclock.go`, `engine/lockwatch_sink_test.go`, `engine/lockwatch_linux_test.go`, `engine/svclock_test.go`.
- Approach: per KTD5. Pass an event kind (screen lock vs sleep) from each platform source into the shared sink; the sink reads config and logs `lockwatch: screen lock — kept unlocked (keep_unlocked_on_screen_lock)` when it skips.
- Test scenarios: setting absent, screen lock wipes sessions (today's behavior); setting true, screen lock keeps sessions and logs; setting true, sleep still wipes; daemon `Session.Lock` with setting true does not relock, `PrepareForSleep(true)` does; config parse round-trips the key.
- Verification: `cd engine && go test -run 'Lockwatch|SvcLock|Config' ./...`.

### U5. Agent-facing text and docs

- Goal: agents and readers know the new behavior and code.
- Requirements: R9, R11.
- Files: `engine/mcp.go`, `engine/mcphermes.go` (if it copies the instructions), `engine/mcp_test.go`, `README.md`, `docs/design/native-store.md` (session section), `contrib/` lock-watch unit comments if they describe relock behavior.
- Approach: per KTD6. README gains a short "Headless and SSH" note and the `keep_unlocked_on_screen_lock` setting with its trade-off in one sentence. No hostnames, home paths, or personal names.
- Test scenarios: instructions string mentions `session_unreachable` and the one-unlock guidance; existing instruction tests updated.
- Verification: `cd engine && go test -run MCP ./...`.

## Verification Contract

- `make test` (runs `cd engine && go test ./...`) and `cd engine && go vet ./...` pass locally.
- CI (`.github/workflows/ci.yml`) green on amd64 and arm64.
- No test touches the real runtime dir, bus, or stores: every new path is reached through package vars, `t.Setenv`, and `t.TempDir()`.

## Definition of Done

- U1 through U5 implemented with the listed tests passing.
- Default behavior unchanged for users who do not set `keep_unlocked_on_screen_lock` and whose environment already carries both variables.
- No dead code from abandoned approaches in the diff.
- PR body lists the new code, the new setting and its trade-off, and that the daemon's prompt-derived unlock is unchanged.

## Appendix

### Sources

- `engine/agent.go` (`unlockExpiryAt`, `mintAgentSessionIfAsk`, `UnlockAgent`, `agentRuntimeDir`), `engine/nativestore.go` (`ensureIdentity`), `engine/keyring.go` (`keyringStore`, `keyringError`), `engine/svcbus.go` (`svcConnect`), `engine/lockwatch*.go`, `engine/svclock.go`, `engine/notifylock.go`, `engine/mcp.go` (instructions), `PanelJobs.qml` (`unlockAgent`).
- Prior art: closed PR #94 plan (unlock on demand) for the settled rule that one passphrase opens both sessions and that the passphrase never travels over MCP; its code is not reused because its units are the on-demand prompt and inject mode, both out of scope.
- `docs/plans/2026-11-29-001-feat-lock-on-lock-watch-plan.md` for the watcher design.
