---
title: "fix: One prompt, one unlock — coalesce unlock prompts and share the provider unlock (v0.7.2) - Plan"
type: fix
date: 2026-11-30
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
---

# fix: One prompt, one unlock (v0.7.2) - Plan

## Goal Capsule

- Objective: after a login, the owner answers at most one OmaSeal passphrase prompt, and that one answer unlocks everything that reads secrets (Secret Service clients, CLI, MCP server, agents) until the shared expiry or a lock event.
- Means: a per-user unlock gate (flock in the agent runtime dir plus an in-process single-flight) around every interactive unlock prompt (KTD1, KTD2); the provider's prompt unlock seeds the same tmpfs native session and agent session the CLI paths use (KTD3), which retires the memory-only prompt-identity machinery (KTD4).
- Authority: owner's request of 2026-11-30 and the settled decisions below; this plan; then existing code conventions and `docs/plans/2026-11-29-2023-fix-one-unlock-plan.md`.
- Stop conditions: evidence that a settled decision cannot work; any change that writes key material outside memory and the existing 0600 tmpfs session files, sends a passphrase over MCP, or lets mode `lock` prompt.
- Execution profile: one branch, one PR, small units, Go tests through existing seams (`t.Setenv`, `t.TempDir`, `agentNow`, `newNativeStoreAt`, package-level prompt vars). No real store, bus, prompter, or credential reads in tests.
- Finish and ship: `lfg` ships the PR; tag v0.7.2 and the pins bump happen after merge, outside this plan.

## Product Contract

### Summary

At login several Secret Service clients ask the locked provider daemon to unlock. Each one opens its own passphrase dialog (the owner answered five). After answering, the CLI, MCP server and agents still report `store locked`, because the provider holds its unlock in memory only.

### Problem Frame

- `engine/svcprompt.go` `mintPrompt` dedups Prompt objects per sender only. Each client's Prompt op calls `unlockViaPrompt`, which calls `guiPromptDesc` unconditionally. N concurrent clients produce N dialogs, and the first success does not stop the others.
- `unlockViaPrompt` stores the identity in the daemon only (`promptIdentity`, `promptExpiry`, `unlock-epoch` marker). It writes no native session files and no agent session, so other processes see a locked store. The 2026-11-29 plan kept this on purpose (its scope line: "provider prompt-derived unlock stays memory-only ... does not arm agents"); the owner now wants one unlock everywhere, which supersedes that line.
- The reverse direction already works: the daemon adopts a CLI-seeded session through `lockedLocked` → `ensureStoreIdentity` → `loadSession`.

### Requirements

One prompt
- R1. At most one OmaSeal unlock prompt is open at a time per user across the provider daemon and CLI processes (`ensureIdentity` prompt, `omaseal agent unlock` interactive prompt).
- R2. A request that arrives while a prompt is open waits for it. Inside one process (the daemon) waiters share the prompt's outcome: success, or the same failure if it was dismissed, timed out, or got a wrong passphrase. A waiter in another process re-checks after the prompt ends: unlocked means no prompt; otherwise it prompts fresh.
- R3. A request that finds the store already unlocked (by any path) does not prompt.
- R4. A waiter whose own context ends (client Dismiss, caller exit) stops waiting without cancelling the prompt for the others.

One unlock
- R5. A successful provider prompt unlock seeds the native tmpfs session and, in ask mode, the agent session, both with one expiry from `unlockExpiryAt`; mode `open` seeds the store session only; mode `lock` agents stay denied (the store unlock for Secret Service clients is unchanged).
- R6. After a provider unlock, `omaseal get`, the MCP server and agents read without a second unlock.
- R7. Every lock event locks the native tmpfs session, the agent session, and the provider daemon's unlocked state: session timer expiry, screen lock (unless `keep_unlocked_on_screen_lock`), suspend, `omaseal agent lock`, Secret Service `Lock`.
- R8. Key material stays in memory and the existing ephemeral-key-wrapped 0600 tmpfs session files; nothing new is written to disk except non-secret lock and outcome files in the runtime dir.

### Acceptance Examples

- AE1. Store locked, five concurrent Secret Service `Unlock` prompt ops: the prompt seam is called once; all five complete with the same result; on success `native-session.*` and (ask mode) `agent-session` exist with the same expiry.
- AE2. Provider unlocked by prompt, then `omaseal get` in another process: decrypts with no prompt.
- AE3. A CLI `ensureIdentity` prompt is open; the provider gets an `Unlock`: no second dialog; when the CLI unlock succeeds the provider op succeeds without prompting.
- AE4. The daemon's shared prompt is dismissed: every daemon caller joined to it returns failure; a request made after it opens a fresh prompt.
- AE5. After a provider unlock, `omaseal agent lock`: the daemon reports locked on its next call and the CLI reports `locked`.

### Scope Boundaries

- No change to the panel's `--passphrase-stdin` path (it does not prompt) beyond what it already does.
- No change to lock-watcher defaults or `keep_unlocked_on_screen_lock` semantics.
- No D-Bus query from the CLI to the daemon; session files remain the shared mechanism.
- Cross-process failure sharing: a CLI waiter queued behind a dismissed daemon prompt (or the reverse) prompts once more rather than inheriting the dismissal. In-process sharing covers the reported storm.
- No CHANGELOG file; release notes come from the release workflow.

### Deferred to Follow-Up Work

- Tag v0.7.2 and the pins bump PR (install.sh, README, ROADMAP, packaging/aur) after merge.

## Planning Contract

### Key Technical Decisions

- KTD1. Cross-process gate: a new `engine/unlockgate.go` holds an exclusive flock on `<agentRuntimeDir>/unlock-prompt.lock` (pattern: `promptLock` in `engine/providers.go`, but opened with `O_NOFOLLOW` and 0600), acquired with `LOCK_NB` polling so a waiter can stop on its context. Holder order: re-check "already unlocked" (R3), then run the gated unlock. The gated unlock is the whole terminal attempt: prompt, unwrap, session seed, and for the CLI loop all its retries. Both the daemon (U2) and the CLI paths (U3) take it. Governs R1, R3. (session-settled: user-directed — chosen over keeping per-client prompts or querying the daemon over D-Bus: the owner wants one prompt and one shared unlock.)
- KTD2. No on-disk outcome stamp: failure sharing is in-process only (KTD3). A cross-process waiter re-checks "already unlocked" after acquiring the flock and otherwise prompts. Chosen over a persisted outcome file: it adds a file protocol and a planted-file risk under the `/tmp` fallback for a case that costs at most one extra dialog. Governs R2.
- KTD3. In-process single-flight inside the daemon: concurrent `unlockViaPrompt` calls join one in-flight unlock and share its error. The shared work runs under a gate-owned context cancelled only when every joined caller's context is done (R4) or the prompt deadline passes. The commit veto that today uses the caller's `ctx.Err()` becomes a daemon lock-generation counter. `lockDaemonLocked` and both branches of `relockForSuspend` (including the identity-nil branch) increment it and cancel the in-flight flight's context, which closes the dialog. The commit refuses if the generation changed since the flight began, so Service.Lock, suspend, or screen lock during an open dialog vetoes. A caller arriving after a generation bump starts a new flight rather than joining the stale one. The dialog text says the unlock opens OmaSeal for apps, the CLI and agents until expiry. Governs R2, R4, R7.
- KTD4. Provider prompt unlock is session-backed: on commit (under `d.mu`), store the identity, call `d.store.seedSession(expiry)`, then `mintAgentSessionIfAsk(expiry)`; a seed failure clears the identity and fails the unlock. The daemon then follows the existing file-derived path in `lockedLocked` (`loadSession` per call), so expiry, `agent lock`, and `lockDaemonLocked` revoke it with no daemon-only state. Remove `promptIdentity`, `promptExpiry`, `checkPromptIdentity`, and the `unlock-epoch` marker write; keep removing a stale `unlock-epoch` file in `lockDaemonLocked` and `clearAgentSession` so upgrades from v0.7.1 leave nothing behind. Governs R5, R6, R7, R8. (session-settled: user-directed — chosen over keeping the provider memory-only: the owner wants one unlock to open the provider vault, the store, and the agent session together; this supersedes the 2026-11-29 plan's memory-only scope line.)
- KTD5. CLI prompt paths join the gate: `nativeStore.ensureIdentity`'s prompt and `UnlockAgent`'s interactive native prompt loop run inside the gate with "already unlocked" = `loadSession()` succeeds. `ensureIdentity` enters the gate only when it can actually prompt (a prompt func is set and a TTY is present); non-TTY callers (MCP server, agents, the daemon's store) keep returning `lockedOrUnreachable()` immediately. When `UnlockAgent` finds the store already unlocked it prints that and, in ask mode, rewrites the agent session with the live native session's expiry so the two windows stay equal. The `--passphrase-stdin` path does not take the gate. Governs R1, R3. (session-settled: user-directed — chosen over gating only the daemon: the owner named the CLI processes in "across the provider and CLI processes".)
- KTD6. Test seam: a package var `svcUnlockPrompt = guiPromptDesc` used by `unlockViaPrompt`, so tests count calls and block on a channel. Governs AE1.

### Assumptions

- The daemon and CLI resolve the same `agentRuntimeDir` (both run as the user with `XDG_RUNTIME_DIR` from the login session, or the v0.7.1 fallback). If they did not, the gate would not span them; the shared session files already depend on the same condition.
- `mintAgentSessionIfAsk` prints its notice to stderr; from the daemon that lands in the journal. The owner's consent moment is the dialog text (KTD3).
- R1 counts passphrase prompts. The ask-mode presence confirm in `UnlockAgent` (`requireUserPresence`) is a separate, owner-initiated step and stays outside the gate.

### Sequencing

U1 (gate) first. U2 (provider) and U3 (CLI) depend on U1 and are independent of each other. U4 (docs) last.

## Implementation Units

### U1. Unlock gate

- Goal: one prompt at a time per user, shared outcome.
- Requirements: R1, R3, R4; KTD1, KTD2.
- Files: `engine/unlockgate.go` (new), `engine/unlockgate_test.go` (new).
- Approach: one helper that takes the caller context, an "already unlocked" check, and the prompt function; returns nil when unlocked by anyone, the shared failure, or the prompt result. Lock and outcome files live under `agentRuntimeDir()`; tests point `XDG_RUNTIME_DIR` at `t.TempDir()`.
- Test scenarios: two goroutines through the gate with a blocking fake prompt, prompt runs one at a time; holder succeeds and the waiter's check sees unlocked, waiter returns nil without prompting; holder fails, the waiter then prompts; waiter context cancelled while waiting returns `context.Canceled` and the holder's prompt continues; already-unlocked check true on entry, no prompt; a symlink planted at the lock path is refused.
- Verification: `cd engine && go test -race -run UnlockGate ./...`.

### U2. Provider: coalesced, session-backed prompt unlock

- Goal: one dialog for many clients; the unlock reaches CLI and agents.
- Requirements: R1, R2, R4, R5, R6, R7, R8; KTD1, KTD3, KTD4, KTD6.
- Files: `engine/svcprompt.go`, `engine/svcbus.go` (fields), `engine/svcitems.go` (`lockedLocked`), `engine/svclock.go` (`relockForSuspend` condition), `engine/svcprompt_test.go` (new), `engine/svclock_test.go`, `engine/svcrevoke_test.go`.
- Approach: per KTD3 and KTD4. The shared flight runs inside the U1 gate with "already unlocked" = the daemon holds a live identity or `loadSession()` succeeds. Existing tests that set `promptIdentity` switch to seeding a session through `seedSession` and assert relock wipes it.
- Test scenarios: five concurrent `unlockViaPrompt` calls with a blocking fake prompt and correct passphrase, prompt called once, all return nil, native session files and agent session (ask mode) carry one expiry equal to `unlockExpiryAt(now)` (AE1); mode open, no agent session written; wrong passphrase, all callers get `unlock_denied`, no session files; one caller's context cancelled mid-prompt, the others still succeed; `lockDaemon` while the fake prompt is blocked, the flight's context is cancelled, the commit is vetoed and no files are written, and a later call prompts again and succeeds; `relockForSuspend` with no identity while the fake prompt is blocked, same veto; gate held by another goroutine that seeds a session, the provider op returns nil without calling `svcUnlockPrompt` (AE3); the description passed to `svcUnlockPrompt` names the wider scope; after a prompt unlock, a second `nativeStore` on the same dirs (the CLI) reads without prompting (AE2); after a prompt unlock, `clearAgentSession` then `locked()` is true (AE5); TTL past expiry, `locked()` is true; `relockForSuspend` wipes the session files and agent session; a stale `unlock-epoch` file is removed by `lockDaemon`.
- Verification: `cd engine && go test -race -run 'Svc|Prompt' ./...`.

### U3. CLI prompt paths join the gate

- Goal: CLI and provider never prompt at the same time.
- Requirements: R1, R3; KTD5.
- Files: `engine/nativestore.go` (`ensureIdentity`; `unwrapIdentity` doc comment), `engine/agent.go` (`UnlockAgent`), `engine/nativestore_test.go`, `engine/agent_unlock_test.go`.
- Approach: per KTD5. Keep existing output lines that tests pin; add one line for the already-unlocked case.
- Test scenarios: `ensureIdentity` with an injected prompt while another goroutine holds the gate and seeds a session, returns nil without calling its prompt (AE3); `ensureIdentity` with no TTY while the gate is held returns the locked error without waiting; `UnlockAgent` ask mode with a live native session writes the agent session with the native session's expiry; `ensureIdentity` with no contention prompts once and mints the agent session as today; `UnlockAgent` in open mode with a live session prompts zero times and reports the store unlocked; `--passphrase-stdin` unchanged.
- Verification: `cd engine && go test -race -run 'Native|Agent|Unlock' ./...`.

### U4. Docs

- Goal: docs describe one prompt and one shared unlock.
- Requirements: R5, R8.
- Files: `docs/design/native-store.md` (session section, lines that call the provider prompt unlock memory-only), `README.md` only if it describes provider unlock behavior.
- Test expectation: none -- documentation only.
- Verification: `rg -n "memory-only|memory only" docs/design/native-store.md` returns no stale claim about the provider prompt unlock.

## Verification Contract

- `make test` (`cd engine && go test ./...`), `cd engine && go test -race ./...` for the touched packages, and `cd engine && go vet ./...` pass locally.
- CI (`.github/workflows/ci.yml`) green.
- No test touches the real runtime dir, bus, prompter, or stores.

## Definition of Done

- U1 through U4 implemented with the listed tests passing.
- No `promptIdentity`, `promptExpiry`, `checkPromptIdentity`, or `unlock-epoch` writer left in the code; stale-marker cleanup remains.
- PR body states: one prompt per user across daemon and CLI; provider unlock now seeds the shared tmpfs session (supersedes the v0.7.1 memory-only line); no new on-disk key material.

## Appendix

### Sources

- `engine/svcprompt.go` (`mintPrompt`, `unlockViaPrompt`, `lockDaemonLocked`, `checkPromptIdentity`), `engine/svcobjects.go` (`Unlock`), `engine/svcitems.go` (`lockedLocked`, `ensureStoreIdentity`), `engine/svclock.go` (`relockForSuspend`), `engine/nativestore.go` (`ensureIdentity`, `unlockIdentity`, `seedSession`, `loadSession`), `engine/agent.go` (`UnlockAgent`, `unlockExpiryAt`, `mintAgentSessionIfAsk`, `clearAgentSession`), `engine/providers.go` (`promptLock`).
- `docs/plans/2026-11-29-2023-fix-one-unlock-plan.md` (v0.7.1 one-unlock design; memory-only scope line superseded by KTD4).
- `docs/solutions/runtime-errors/store-locked-over-ssh-missing-runtime-dir.md` (runtime-dir resolution both processes rely on).
