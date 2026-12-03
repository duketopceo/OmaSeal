---
title: "fix: Bounded, announced waits on the unlock prompt gate (v0.7.3) - Plan"
type: fix
date: 2026-12-01
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
---

# fix: Bounded, announced waits on the unlock prompt gate (v0.7.3) - Plan

## Goal Capsule

- Objective: a passphrase prompt left open in a forgotten terminal no longer stalls every other unlock. Anyone waiting is told why, nobody waits without limit, and the forgotten prompt gives the gate back on its own.
- Means: the v0.7.2 per-user unlock gate keeps its one-prompt-at-a-time contract; waiters get a contention notice and a bounded wait that fails with `unlock_pending` (KTD1, KTD2); the TTY passphrase read is bounded and restores the terminal on timeout (KTD3).
- Authority: owner request of 2026-12-01 (P2 left unchecked in PR #104), the settled decisions below, this plan, then existing code conventions and `docs/plans/2026-11-30-1114-fix-unlock-coalesce-and-provider-share-plan.md`.
- Stop conditions: evidence that a settled decision cannot work; any change that lets two passphrase prompts run at once, writes key material anywhere new, or makes non-TTY callers (agents, MCP server) wait on the gate.
- Execution profile: one branch, one PR, Go tests through existing seams (`unlockGatePoll`, `unlockGateContended`, `svcUnlockPrompt`, `readPassphraseTTY`, `stdinIsTTY`, temp runtime dir). No real store, bus, terminal, or credential reads in tests.
- Finish and ship: `lfg` ships the PR. Tag `v0.7.3` and the pins bump PR (from the release workflow) follow the merge, outside this plan. The binary version comes from the tag via ldflags (`engine/version.go`), so no version file changes here.

---

## Product Contract

### Summary

Waiters on the unlock gate print or log a "waiting for another unlock prompt" notice and give up after a bounded wait with code `unlock_pending`. A TTY passphrase prompt that nobody answers times out, restores the terminal, and releases the gate.

### Problem Frame

v0.7.2 serialises every interactive unlock behind a per-user flock (`engine/unlockgate.go`). The holder's TTY prompt (`term.ReadPassword`) has no deadline, and waiters poll the flock with a context that has no deadline either. A terminal left at `OmaSeal passphrase:` therefore blocks the provider daemon's unlock flight (GUI/Secret Service clients), other terminals, and `omaseal agent unlock` from the panel, silently and indefinitely. Separately, #106 added a TTY branch in `UnlockAgent` that prompts without joining the gate, which breaks the v0.7.2 one-prompt rule.

### Requirements

- R1. A caller that finds the gate held reports, once per wait, that it is waiting for another unlock prompt. CLI callers write it to stderr; the provider daemon writes it to the OmaSeal log.
- R2. A gate waiter gives up after a bounded wait and returns an error with code `unlock_pending` and a help line that tells the user to answer or cancel the other prompt and retry. It never prompts after giving up.
- R3. A TTY passphrase prompt that gets no answer within a bound returns, restores terminal echo, and releases the gate. The caller fails with code `unlock_timeout`. EOF and process exit already release the flock (the kernel drops it when the fd closes); that stays true.
- R4. v0.7.2 behaviour is otherwise unchanged: one prompt at a time per user, a waiter that finds the store unlocked skips its prompt, in-daemon callers share one flight's result, and one unlock opens provider, store and agent session.
- R5. The `agent unlock` TTY branch added in #106 joins the gate, so it cannot prompt while another prompt is open.
- R6. Non-TTY readers (agents, MCP server, daemon store reads) still fail fast with `locked` and never wait on the gate.
- R7. User-facing docs name the new codes: README's unlock section and the MCP server instructions in `engine/mcp.go`.

### Scope Boundaries

- Not changing GUI prompt bounds: `guiPromptTimeout` (5 min) already bounds pinentry/zenity and the provider dialog.
- Not adding a cross-process "who holds the gate" file. Considered: it would let the notice name the holder, but it adds a stored file and cleanup for a one-line message; the generic notice is enough unless users report confusion about which prompt is open.
- Not handling SIGINT terminal restoration for the existing prompt beyond what `term.ReadPassword` does today; the flock is released on exit regardless (R3).
- MCP server: it never joins the gate (R6), so it gets no new outcome. Its instructions only learn the new codes so an agent that runs `omaseal agent unlock` relays them correctly.

---

## Planning Contract

### Key Technical Decisions

- KTD1. Keep the single per-user flock gate and the shared outcome. (session-settled: user-directed — chosen over removing the lock or allowing concurrent prompts: v0.7.2 is correct apart from unbounded silent waits.)
- KTD2. Waiters time out with a named code rather than waiting forever. (session-settled: user-directed — chosen over an indefinite wait with only a notice: agents and GUI clients must not hang.) The code is `unlock_pending` (another prompt is still open; retry later). It follows the existing snake_case codes (`unlock_denied`, `session_unreachable`). The bound is a package var `unlockGateMaxWait`, default 60s, applied inside `acquireUnlockGate` in addition to the caller's ctx, so every caller gets it without threading deadlines through three call sites. 60s is long enough for a person to finish typing at the other prompt and short enough that a GUI client sees a dismissed prompt it can retry.
- KTD3. An abandoned CLI prompt releases the gate. (session-settled: user-directed — chosen over relying on the user to return to the terminal: a stuck terminal must not block all unlocks.) `nativePassphrasePromptTTY` reads through a seam (`ttyReadPassword`) in a goroutine, saves terminal state first, and on a `ttyPromptTimeout` (default 2 min) restores the state, prints a newline and a one-line "passphrase prompt timed out" to stderr, and returns an `unlock_timeout` error. The read goroutine may stay blocked on stdin; the CLI returns and exits, which is acceptable for a one-shot command. `term.ReadPassword` itself cannot be cancelled, so this is the smallest form that frees the gate.
- KTD4. The notice is a callback, not a print inside `acquireUnlockGate`. `withUnlockGate` gains a notice argument (or an options value) that the existing `unlockGateContended` hook point calls once; CLI call sites pass a stderr writer, the daemon passes a `WriteLog` line. This keeps the gate free of output policy and lets tests assert the notice.
- KTD5. The #106 TTY branch in `UnlockAgent` runs inside `withUnlockGate` with an `unlocked` check that returns false, because in ask mode the typed passphrase is the presence proof for the agent session and must still be asked even if the store is already unlocked. It only gains serialisation.

### High-Level Technical Design

Waiter timeline when terminal A sits at the prompt and the provider daemon asks to unlock:

```mermaid
sequenceDiagram
  participant A as Terminal A (holder)
  participant G as Unlock gate (flock)
  participant D as Provider daemon (waiter)
  A->>G: acquire (ok)
  A->>A: TTY prompt, no answer
  D->>G: acquire (EWOULDBLOCK)
  D->>D: log "waiting for another unlock prompt"
  Note over D: polls up to unlockGateMaxWait (60s)
  D-->>D: fail unlock_pending, prompt completes dismissed
  Note over A: ttyPromptTimeout (2 min)
  A->>A: restore terminal, unlock_timeout
  A->>G: release
```

### Assumptions

- A provider unlock flight that fails with `unlock_pending` completes its Secret Service prompt as dismissed, the same way any other flight error does today; clients retry on their own schedule.
- 60s waiter and 2 min holder bounds are acceptable defaults; both are package vars so tests shorten them and a later release can tune them.

---

## Implementation Units

### U1. Bounded, announced gate wait

**Goal:** waiters report contention once and stop after `unlockGateMaxWait` with `unlock_pending`.

**Requirements:** R1, R2, R4; KTD1, KTD2, KTD4.

**Dependencies:** none.

**Files:** `engine/unlockgate.go`, `engine/unlockgate_test.go`.

**Approach:**
1. Add `unlockGateMaxWait` (package var, 60s) and apply it as a timeout derived from the caller's ctx inside the acquire loop.
2. On that timeout (not on the caller's own ctx ending) return `newError("unlock_pending", ...)` with a help line along the lines of "another OmaSeal unlock prompt is open; answer or cancel it, then retry". A caller ctx that ends first still returns `ctx.Err()` as today.
3. Add a notice callback to `withUnlockGate`/`acquireUnlockGate`, called once on first contention next to the existing `unlockGateContended` hook. A nil callback is allowed.

**Patterns to follow:** existing `unlockGatePoll`/`unlockGateContended` package-var seams; `newError` in `engine/errors.go`.

**Test scenarios:**
- A holder keeps the gate; a waiter with `unlockGateMaxWait` shortened returns an error whose code is `unlock_pending`, its unlock func never runs, and the notice callback ran exactly once.
- A waiter whose own ctx is cancelled before the max wait still returns `ctx.Err()` (existing `TestUnlockGateWaiterCancel` keeps passing).
- A waiter that gets the gate before the max wait (holder releases) proceeds as in v0.7.2: the existing share-success and prompt-after-failure tests keep passing, and the notice fired once.
- An uncontended acquire never calls the notice.

**Verification:** gate tests pass under `-race`.

### U2. Bounded TTY passphrase read

**Goal:** an unanswered TTY prompt returns `unlock_timeout`, restores the terminal, and lets its caller release the gate.

**Requirements:** R3; KTD3.

**Dependencies:** none.

**Files:** `engine/nativestore.go`, `engine/nativestore_test.go`.

**Approach:**
1. Introduce seams for the raw read and for terminal state save/restore (default to `term.ReadPassword`, `term.GetState`, `term.Restore`), plus `ttyPromptTimeout` (package var, 2 min).
2. `nativePassphrasePromptTTY` saves state, runs the read in a goroutine, and selects on its result or the timeout. On timeout it restores state, prints a newline and a short timeout message to stderr, and returns `newError("unlock_timeout", ...)`.
3. In `ensureIdentity`, a prompt error is already treated as declined and ends in `lockedOrUnreachable()`; keep that, but return the `unlock_timeout` error itself when the prompt timed out so the CLI shows why.

**Patterns to follow:** existing `nativePromptGUI` / `readPassphraseTTY` seam style.

**Test scenarios:**
- Read seam blocks forever, `ttyPromptTimeout` shortened: the prompt returns a `unlock_timeout` error within the bound and the restore seam was called once.
- Read seam returns a passphrase immediately: the value is returned, restore is not forced by the timeout path, no timeout message.
- Read seam returns an error (EOF): the error is returned promptly.
- Abandonment releases the gate: `ensureIdentity` on a TTY (stubbed) with a blocking read and a short timeout returns `unlock_timeout`, and afterwards `acquireUnlockGate` succeeds immediately.

**Verification:** nativestore tests pass under `-race`; no test touches a real terminal.

### U3. Wire notices and the #106 TTY branch into the gate

**Goal:** every gate caller passes the right notice, and `agent unlock` on a TTY is serialised.

**Requirements:** R1, R4, R5, R6; KTD4, KTD5.

**Dependencies:** U1, U2.

**Files:** `engine/svcprompt.go`, `engine/nativestore.go`, `engine/agent.go`, `engine/svcprompt_test.go`, `engine/agent_unlock_test.go`.

**Approach:**
1. Provider daemon `runUnlockFlight`: notice writes a log line such as "provider: unlock waiting for another unlock prompt". The flight error (`unlock_pending`) flows to all joined callers as today.
2. `ensureIdentity` (TTY only) and the `UnlockAgent` gate block: notice writes "waiting for another OmaSeal unlock prompt (another terminal or dialog)…" to stderr.
3. Wrap the #106 TTY attempt loop in `withUnlockGate` with `unlocked` returning false and the stderr notice; its behaviour inside the gate is unchanged.
4. Non-TTY readers keep skipping the gate (R6); no change.
5. `UnlockAgent`'s existing gate block (panel/GUI path) writes the ask-mode agent session before it waits. When that wait ends in `unlock_pending`, follow the existing ask-mode rule for a failed store prompt: keep the agent session, print a stderr warning that names `unlock_pending` and says the open prompt will unlock the store, and return the error so the caller sees a non-zero exit. In open mode it is simply the command's error.

**Test scenarios:**
- Stuck CLI prompt plus waiting provider request: the test holds the gate via `acquireUnlockGate` (standing in for a terminal at the prompt), calls the daemon's Unlock with a shortened `unlockGateMaxWait`; the fake prompt is never called, the call fails with `unlock_pending`, and the log captured the waiting notice. After release, a fresh Unlock prompts once and succeeds.
- `agent unlock` TTY branch with the gate held: stubbed `readPassphraseTTY` is not called, the command fails with `unlock_pending`, and stderr carried the notice.
- `agent unlock` TTY branch with the gate free behaves as #106's existing tests expect.
- `agent unlock` non-TTY path, ask mode, presence stubbed, gate held: fails with `unlock_pending`, the agent session expiry file remains, and stderr carries the warning.
- Existing `TestPassphraseStdinIgnoresUnlockGate` keeps passing (stdin path still bypasses the gate).

**Verification:** `go test ./...` and `go vet ./...` pass in `engine`; provider and agent unlock tests pass under `-race`.

### U4. Document the codes

**Goal:** users and agents can act on the new codes.

**Requirements:** R7.

**Dependencies:** U1–U3.

**Files:** `README.md`, `engine/mcp.go`, `ROADMAP.md`.

**Approach:** README "One unlock, SSH, and screen lock" gains two sentences: a second prompt waits for the open one with a notice, gives up after a minute with `unlock_pending`, and an unanswered terminal prompt times out after two minutes with `unlock_timeout`. The MCP instructions add: for `unlock_pending`, another unlock prompt is open; ask the user to answer it, then retry, and do not open another. ROADMAP gets a done line for v0.7.3 beside the v0.7.2 entry.

**Test expectation:** none — docs and instruction text only; existing MCP instruction tests, if any match on text, must keep passing.

**Verification:** text renders; `go test ./...` still green.

---

## Verification Contract

- `cd engine && go test ./...` and `go vet ./...` pass.
- `go test -race -run 'UnlockGate|Svc.*Unlock|AgentUnlock|EnsureIdentity|PassphraseTTY' ./...` (or the equivalent names the implementer creates) passes.
- The two owner-named scenarios exist as tests: stuck CLI prompt plus waiting provider request (notice and `unlock_pending`), and lock released on prompt abandonment.
- No test reads a real store, terminal, bus, or credential file.

## Definition of Done

- U1–U4 landed in one PR with the tests above green in CI.
- One prompt at a time still holds across provider, CLI `get`, and `agent unlock` (TTY and GUI).
- No abandoned experimental code in the diff.
