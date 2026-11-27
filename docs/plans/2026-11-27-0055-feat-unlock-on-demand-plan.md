---
title: Unlock on Demand for Agents - Plan
type: feat
date: 2026-11-27
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
deepened: 2026-11-27
---

# Unlock on Demand for Agents - Plan

## Goal Capsule

- **Objective:** When an agent needs a secret while OmaSeal is locked, the owner is asked once, on their own screen, and the agent then gets the secret or a clear named answer, never "I can't get access, run this command".
- **Means:** The MCP server runs a single cross-process unlock request that shows one passphrase prompt and lets waiting tool calls resume after unlock (KTD2, KTD3).
- **Authority:** R-IDs win on product behavior; KTDs win on mechanism within their cited Rs; units override neither.
- **Execution profile:** Go engine (`engine/`) plus Linux packaging (`contrib/`, `install.sh`, docs); tests run without a display through existing function seams.
- **Stop conditions:** Stop and report if any change would let a DENY secret prompt, accept a passphrase over MCP, or show two prompts at once (R6, R7, R8).
- **Who ships:** the implementing agent opens the PR; the owner merges.

---

## Product Contract

### Summary

Agents keep calling `omaseal_get` as they do today. If the store or agent session is locked, the owner gets a desktop notification and one masked passphrase prompt that names the requesting agent and the secret. One correct passphrase unlocks the store and the agent session for the normal session window, and every waiting call returns its secret. A decline, timeout, or missing display returns a named outcome the agent can act on without nagging the user. Every MCP call is logged with who asked, what, and how it ended.

### Problem Frame

Today a locked store makes every agent call fail at once with `agent_unauthorized` or `locked`, and the server instructions tell the agent to ask the user to run `omaseal agent unlock`. The owner unlocks on their own schedule (plugin, CLI, login) and does not want agents stopping to ask for terminal commands. Locking on timer, screen lock and suspend stays; what changes is that a locked store becomes a request to the owner instead of a dead end.

### Key Decisions

- **Agent calls wait while the owner is prompted.** (session-settled: user-directed — chosen over failing immediately with "run `omaseal agent unlock`": the owner does not want agents saying they cannot get access.) Governs R1, R3.
- **One passphrase unlock opens store and agent session together.** (session-settled: user-directed — chosen over a separate agent unlock: the owner types the password once.) Governs R2.
- **Locking stays on timer, screen lock and suspend; nothing else blocks access.** (session-settled: user-directed — chosen over per-read approval: "lock it on time/laptop or device lock, not blocking access".) Governs R2, R10.
- **Defaults: 120 s wait, 5-minute decline cooldown, prompt names agent and secret.** (session-settled: user-approved — chosen over no wait, no cooldown and a generic prompt: limits prompt fatigue while keeping agents unblocked.) Governs R3, R5, R9.
- **DENY and mode lock never prompt; the passphrase never travels over MCP; one prompt at a time.** (session-settled: user-approved — chosen over prompting for DENY secrets or accepting a passphrase via MCP: stops a rogue agent from pushing the owner into typing the password or reading denied secrets.) Governs R6, R7, R8.
- **Engine first; plugin UI and macOS follow as separate PRs.** (session-settled: user-approved — chosen over one large PR: reviewable changes.)
- **Agents use secrets by injection, not by reading them.** (session-settled: user-directed — chosen over agents reading values through `omaseal_get`: the owner asked for an inject mode where "the agent never sees the values" and for `omaseal get` to be blocked in agent permissions.) Governs R16, R17, R18, R14.
- **Every dialog says what it is asking for.** (session-settled: user-directed — chosen over the current fixed "OmaSeal / Secret:" header with details only in the description: the owner asked to fix the ask-save dialog so it shows what it is asking for.) Governs R19.

### Requirements

**Unlock on demand**

- R1. When `omaseal_get` or `omaseal_resolve` needs a secret and the store or agent session is locked in mode ask, the server asks the owner to unlock instead of failing.
- R2. A correct passphrase in that prompt unlocks the native store and the agent session with the same expiry rule as every other unlock (`unlockExpiryAt`).
- R3. A waiting call returns the secret after unlock; the wait is bounded at 120 s by default.
- R4. Calls that arrive while a prompt is open, in the same or another `omaseal mcp` process, join that prompt and share its outcome; a retried call joins too.

**Outcomes the agent receives**

- R5. Each non-success ends in one named code: `unlock_declined`, `unlock_timeout`, `unlock_unavailable`, `unlock_pending`, `manifest_denied`, or `agent_locked`, with a one-line message written for the agent, not a shell command.
- R6. A DENY secret returns `manifest_denied` and never prompts; mode lock returns `agent_locked` and never prompts.
- R7. The passphrase is only ever typed into OmaSeal's own prompt; no MCP tool accepts it.

**Prompt safety**

- R8. At most one unlock prompt is visible per store at a time.
- R9. The prompt names the secret and the requesting agent, showing the client-reported name as claimed and the parent process as observed.
- R10. No prompt is shown when there is no graphical session, over SSH, or while the screen is locked; the call returns `unlock_unavailable` at once.
- R11. After a decline the store does not prompt again for 5 minutes; after a timeout, for 60 s; wrong passphrases get 3 tries in one prompt, then count as a decline.

**Visibility**

- R12. Every MCP tool call writes one hash-chained log line with client, tool, target, result and seconds waited.
- R13. `omaseal_status` reports whether the store is locked, whether an unlock request is pending, and any cooldown remaining.
- R14. The MCP server instructions tell agents to use secrets through `omaseal_run` and wait if the store is locked; they never tell the agent to ask the user to run commands.

**Locking and login**

- R15. The repository ships the screen-lock watcher and a login unlock unit, and `install.sh` installs them.

**Inject mode and agent reads**

- R16. An MCP tool `omaseal_run` runs a command with named secrets set as environment variables and returns the exit code and output; the secret values never appear in the tool's result.
- R17. Every secret `omaseal_run` injects passes the same checks as a read (name, existence, DENY, mode, unlock on demand), and each run is logged with client, command name, the secret names and the result.
- R18. With the agent reads policy set to `inject`, `omaseal_get` and `omaseal_resolve` refuse agents with the named code `use_inject`; turning reads back to `direct` needs the strict presence confirmation. The owner's agent clients (Claude Code, Codex) also deny `omaseal get`, `reveal`, `getver` and `resolve` and the MCP read tools.

**Dialogs**

- R19. Every OmaSeal passphrase or secret dialog names, in its title or field label, what it is asking for: saving which secret, or unlocking for which agent and secret.

### Acceptance Examples

- AE1. **Covers R1, R2, R3.** **Given** mode ask and a locked store, **when** Claude Code calls `omaseal_get openrouter/default` and the owner types the right passphrase within 120 s, **then** the call returns the secret and `omaseal agent status` shows an active session ending at the usual window.
- AE2. **Covers R4, R8.** **Given** a pending prompt raised by Codex, **when** Claude Code asks for a different secret, **then** no second prompt appears and both calls return after the one unlock.
- AE3. **Covers R6.** **Given** a DENY rule for `prod/db` and a locked store, **when** an agent calls `omaseal_get prod/db`, **then** it gets `manifest_denied` and no prompt or notification appears.
- AE4. **Covers R11, R5.** **Given** the owner declined a prompt 2 minutes ago, **when** any agent asks for a secret, **then** it gets `unlock_declined` with the remaining cooldown and no prompt appears.
- AE5. **Covers R10.** **Given** an `omaseal mcp` process started over SSH, **when** it needs a secret, **then** it returns `unlock_unavailable` immediately.

### Scope Boundaries

**Deferred to Follow-Up Work**

- Provider (Secret Service) prompt unlock opening the agent side: it holds the identity in memory only by design (`engine/svcprompt.go`, KTD2 of the provider plan); reconciling that is its own decision.
- Shell plugin UI: lock state in the bar, countdown, Lock button, access feed, pending-request banner (phase 2).
- macOS prompt, macOS login agent and macOS screen-lock locking (phase 3).

**Considered and not built**

- A separate `omaseal_request_unlock` tool: waiting inside the read and run tools already covers it and a second path doubles what agents must learn; revisit if a client cannot hold a call open at all.
- Detecting encoded secrets (base64, hex) in `omaseal_run` output: scrubbing exact values stops accidental exposure; a command built to leak a value can always encode it differently, so the docs state the limit instead.
- Prompting for `omaseal_set`, `omaseal_delete` and other write tools: reads are the reported pain; writes keep returning a named locked outcome. Revisit if agents report blocked writes.
- MCP elicitation for the passphrase: the spec forbids collecting passwords through form elicitation.
- MCP progress notifications during the wait: clients may ignore them, and KTD4's `unlock_pending` return already covers short-timeout clients; revisit if a long-timeout client starts cutting calls at 120 s.
- Withdrawing the prompt when the last waiter cancels: it needs a cross-process waiter registry, and leaving the prompt up is harmless because it is the owner's to answer and ends at its deadline.

---

## Planning Contract

### Key Technical Decisions

- KTD1. **Fix the gate order before adding any prompt.** `callMCPTool` runs `CheckAgentOperation` before the manifest check (`engine/mcp.go`), so a DENY secret in a locked store reports `agent_unauthorized`; a prompt wrapper on that error would prompt for DENY secrets. New order: validate the name (strict component charset, length cap), resolve the reference, confirm the secret exists in the store index (readable while locked), manifest (DENY), mode lock, cooldown, can-prompt, prompt; after unlock, rerun the whole chain. An invalid name returns `invalid_name` and an unknown one `not_found`, both without prompting, so an agent cannot spend the owner's attention or the cooldown on made-up names. Governs R6, R11.
- KTD2. **Cross-process coordinator in the runtime dir, owned by a process, not a call.** Each agent client runs its own `omaseal mcp`, and the provider daemon is optional and installed inert, so coordination uses an exclusive non-blocking `flock` on a runtime-dir lock file plus a small state file (pending request, holder pid, absolute deadline, cooldown-until and its cause, last outcome). The process that wins the lock runs the prompt on a detached goroutine that lives until answer or deadline, independent of the call that started it, so a 50 s `unlock_pending` return or a cancelled call never closes the prompt. Other waiters poll the state file and the native session files; if the holder pid is gone, a waiter takes the lock and prompts once more under the original deadline without charging a cooldown. Mirrors `promptLock` (`engine/providers.go`) but non-blocking with polling, because a blocking flock cannot honor the deadline. A daemon-owned prompt was considered: it fails whenever the provider is not running. Governs R4, R8, R11.
- KTD3. **Concurrent `tools/call` dispatch with cancellation.** `runMCP` is a serial stdio loop and drops id-less messages, so one 120 s wait would freeze ping and cancellation for that client. Dispatch each `tools/call` on its own goroutine behind a single writer mutex, track in-flight requests by id, and honor `notifications/cancelled` by ending that call's wait without a response; the prompt itself is unaffected (KTD2). Governs R3, R4.
- KTD4. **Client-aware wait with `unlock_pending`.** Codex (`tool_timeout_sec` default 60 s) and Cursor (~60 s) would cut a 120 s call. Calls from those clients, and from unknown clients, return `unlock_pending` at 50 s; this is not a final outcome: the prompt keeps running to the 120 s deadline and a retry joins it (R4). Claude Code and OpenCode, whose timeouts are hours, wait the full window. Client identity comes from `initialize` `clientInfo.name`, matched case-insensitively against a short-timeout list (`codex`, `cursor`) and a long-timeout list (`claude-code`, `opencode`); anything else is unknown. `OMASEAL_MCP_WAIT_SECONDS` overrides the wait for every client. Codex users who want the full wait set `tool_timeout_sec = 150` and `OMASEAL_MCP_WAIT_SECONDS = 120` together. (session-settled: user-approved — the 120 s default is kept; conflict noted: some clients cannot hold a call that long, so this KTD adds the pending return rather than shortening the wait.) Governs R3, R5.
- KTD5. **Reuse the existing GUI prompt and unlock path, with sanitized text.** The prompt is `guiPromptDesc` (`engine/guiprompt.go`). Its description and the KTD6 notification body are built only from sanitized parts on separate labelled lines: the claimed agent (KTD8 sanitizer), the observed parent process (`requesterName`), the tool, and the secret name (already validated by KTD1, capped at 96 chars). On success the passphrase goes through the same `unlockIdentity` plus `writeSessionExpiry` path as `omaseal agent unlock --passphrase-stdin` (`engine/agent.go`), so R2 holds by construction. `guiPromptDesc` returns the same error for cancel and timeout; the coordinator tells them apart by checking its own deadline. A request during a cooldown returns the outcome that started it with the seconds remaining: `unlock_declined` for a decline cooldown, `unlock_timeout` for a timeout cooldown. Governs R2, R5, R7, R9, R11.
- KTD6. **Desktop notification over D-Bus, non-fatal.** Send `org.freedesktop.Notifications.Notify` with godbus (already a dependency) when a prompt opens: title "OmaSeal unlock requested", body built per KTD5, urgency critical. Any notify error is logged and ignored; the prompt is the approval, the notification only draws attention. Governs R1, R9.
- KTD7. **Prompt availability check before prompting.** `unlock_unavailable` when `graphicalSession()` is false, when `SSH_CONNECTION` or `SSH_TTY` is set, or when the screen is locked. SSH wins over a stray `DISPLAY`. The screen-locked marker counts only while fresh: the lock watcher rewrites it every poll, a marker older than 10 s triggers a direct lock-state probe (the same `omarchy-hyprland-session-locked` / `loginctl` check the watcher uses), and an absent marker means unlocked. A dead watcher therefore cannot block prompting. Governs R10.
- KTD8. **Structured log fields on one line.** MCP calls log `mcp <tool> <svc/acct> client=<name> result=<code> waited=<s>` through `WriteLog`; extend the anchored regexes in `engine/analytics.go` so stats keep counting reads. Client names are sanitized to `[A-Za-z0-9._-]`, max 48 chars. Governs R12.
- KTD10. **`omaseal_run` reuses `omaseal run`'s injection, with argv only and scrubbed output.** The tool takes `command` as an argument array (no shell string), an `env` map of `NAME -> service/account or omaseal:// reference`, optional `cwd`, and `timeout_s` (default 120, max 600). It resolves each secret through the U1 gate chain and U4's unlock-on-demand wait, then executes through the existing `engine/run.go` injection path. stdout and stderr are each capped at 64 KiB, and every exact injected value (and its whitespace-trimmed form, when at least 4 characters) is replaced with `***` before the result is returned. Scrubbing stops accidental exposure, not a command that deliberately encodes a secret; the docs say so. Governs R16, R17.
- KTD11. **Inject-only is an engine policy, client rules are a second layer.** `agent.json` gains `agent_reads` (`direct` default, or `inject`), set with `omaseal agent reads inject|direct`; switching to `direct` uses `requirePresenceStrict` because it loosens. Under `inject`, MCP `omaseal_get` and `omaseal_resolve` return `use_inject` pointing at `omaseal_run`, and `omaseal_status` reports the policy. The CLI `get` is not changed by this policy (the owner's terminal keeps working); agents' shell access to it is denied by client permission rules, which the owner applies on their machines. Governs R18.
- KTD12. **Dialog title and label carry the purpose.** `guiPromptDesc` takes a title and field label alongside the description; pinentry gets them via `SETTITLE` / `SETPROMPT` and zenity via `--title` / `--text`, escaped like the description. ask-save uses title "OmaSeal: save secret" and label `<service>/<account>:`; unlock on demand uses "OmaSeal: unlock for <agent>" and label "Passphrase:", with the secret named in the description; `agent unlock` uses "OmaSeal: unlock" and "Passphrase:". Governs R19.
- KTD9. **Additive status fields.** `omaseal_status` and `agent status --json` gain `locked`, `unlock_pending`, `cooldown_remaining_s`; existing keys are unchanged and the key-set stability tests are updated on purpose. Governs R13.

### High-Level Technical Design

Request path for a read while locked:

```mermaid
sequenceDiagram
  participant A as Agent client
  participant M as omaseal mcp
  participant C as Unlock coordinator (runtime dir)
  participant O as Owner
  A->>M: tools/call omaseal_get svc/acct
  M->>M: resolve ref, manifest, mode, cooldown, can-prompt
  M->>C: request unlock (agent, tool, target)
  alt no prompt open
    C->>O: notification + passphrase prompt
  else prompt already open
    C-->>M: join pending request
  end
  O-->>C: passphrase (or decline / no answer)
  C->>C: unlockIdentity + writeSessionExpiry
  C-->>M: outcome
  M->>M: rerun gate chain, read secret
  M-->>A: secret or named outcome
```

Coordinator states, shared through the runtime-dir state file:

```mermaid
stateDiagram-v2
  [*] --> Idle
  Idle --> Prompting: request and can prompt
  Idle --> Cooldown: request during cooldown
  Prompting --> Unlocked: correct passphrase
  Prompting --> Cooldown: declined or 3 wrong tries (5 min)
  Prompting --> Cooldown: deadline passed (60 s)
  Prompting --> Prompting: holder process gone, waiter takes over
  Cooldown --> Idle: cooldown expired
  Unlocked --> Idle: session expires or lock
```

### Assumptions

- Agents call one tool to read; `omaseal_resolve` follows the same path as `omaseal_get`.
- The lock watcher ships as the poller already in use (`omarchy-hyprland-session-locked`, with a `loginctl` lock-state fallback) rather than a new logind listener.
- The 60 s timeout cooldown and 3-try limit are acceptable defaults; neither is user-configurable in this phase.
- Treating unknown MCP clients as short-timeout (50 s pending return) is the safe default.

### Sequencing

U1 is the prerequisite for everything that waits. U2 and U3 can land in parallel after U1. U4 joins them. U5 follows U4. U6 follows U3 and can land in parallel with U4. U7 can land with U2 and U3 (it owns `guiprompt.go` and `asksave.go`). U8 follows U4. U9 follows U8; U5's wording lands after U9 so it can point agents at `omaseal_run`.

### System-Wide Impact

- **Every MCP client** sees new outcome codes and rewritten instructions; agents that parsed the old `agent_unauthorized` help text lose it (U4, U5).
- **Auth boundary:** an agent request can now cause a passphrase prompt on the owner's screen; R6, R7, R8, R10 and R11 bound who can trigger it and how often.
- **Status JSON** read by the shell plugin gains three keys; the plugin ignores unknown keys, so nothing breaks before phase 2 uses them (U5).
- **Log format** consumers: the panel log view renders raw messages and needs no change; `omaseal stats` depends on the regexes updated in U2.
- **Existing installs:** `install.sh` now enables the lock watcher and login unit; machines that already run a hand-installed `omaseal-lock-watch` (the owner's) must replace it rather than run two (U6).
- **MCP server concurrency:** the server becomes multi-goroutine; store access already serializes through file locks, but shared server state (client name, in-flight map) needs its own guard (U1).

### Risks & Dependencies

| Risk | Decision |
|---|---|
| Codex and Cursor cut tool calls at about 60 s | Mitigated: KTD4 returns `unlock_pending` at 50 s and retries join the open prompt. |
| pinentry-gnome3 misbehaves on Wayland or without the gcr prompter | Mitigated by the existing prompter order and `OMASEAL_GUI_PROMPT` override; a prompt failure is `unlock_unavailable`, never a hang. |
| No notification daemon running | Accepted: notification errors are logged and ignored (KTD6). |
| Prompt fatigue or a rogue agent prompting repeatedly | Mitigated: one prompt per store, store-wide cooldowns, requester named as claimed (R8, R9, R11). |
| A spoofed `clientInfo.name` makes the prompt look trustworthy | Mitigated: the prompt shows the observed parent process next to the claimed name (R9). |
| Race between an unlock and a concurrent `agent lock` | Accepted: the coordinator rechecks the session after unlock; a lock that wins leaves the call returning a locked outcome, which is safe. |
| Client timeout figures come from vendor docs that may change | Accepted: `OMASEAL_MCP_WAIT_SECONDS` overrides the per-client choice without a release. |

---

## Implementation Units

### U1. Concurrent MCP dispatch and gate order

- **Goal:** `tools/call` runs concurrently with cancellation, and the gate order checks name validity, existence and DENY before lock state.
- **Requirements:** R6, R3, R4; KTD1, KTD3.
- **Dependencies:** none.
- **Files:** `engine/mcp.go`, `engine/mcp_concurrency_test.go` (new), `engine/mcp_policy_test.go`.
- **Approach:**
  1. Split `runMCP` into a reader loop and per-request goroutines for `tools/call`; serialize writes to stdout with one mutex.
  2. Keep a map of in-flight request ids to cancel funcs; on `notifications/cancelled` cancel the matching context and send no response.
  3. Reorder `callMCPTool` gates per KTD1 without changing outcomes for unlocked stores.
- **Patterns to follow:** existing `mcp.go` request/response types; the hand-written stdio protocol tests in `mcp_policy_test.go`.
- **Test scenarios:**
  - A slow `tools/call` does not block a `ping` sent after it; the ping answers first.
  - `notifications/cancelled` for an in-flight id stops that call and produces no response for it.
  - Two concurrent responses are written as two whole JSON lines, never interleaved.
  - A DENY secret with mode ask and no session returns `manifest_denied`, not `agent_unauthorized`.
  - Mode lock with an ALLOW secret still returns `agent_locked`.
  - A name with a control character or markup returns `invalid_name`; an unknown well-formed name on a locked store returns `not_found`.
- **Verification:** the existing MCP and policy tests pass unchanged apart from the corrected DENY case.

### U2. Client identity and structured access logging

- **Goal:** the server records the client name from `initialize` and logs every tool call with client, tool, target, result and wait time.
- **Requirements:** R12, R9; KTD8.
- **Dependencies:** U1.
- **Files:** `engine/mcp.go`, `engine/analytics.go`, `engine/mcp_log_test.go` (new), `engine/analytics_test.go`.
- **Approach:**
  1. Parse `params.clientInfo.name` in `initMCPResult` and keep it on the server state; sanitize per KTD8; absent becomes `unknown`.
  2. Log one line per call on success and on every named failure, replacing the separate success and failure log calls for MCP.
  3. Extend the `accessLogRe` and `opTelemetryRe` patterns so `omaseal stats` still counts MCP reads.
- **Patterns to follow:** `WriteLog` usage and `caller=` suffix from the unlock-window change; analytics regex tests.
- **Test scenarios:**
  - `initialize` with `clientInfo.name` "claude-code" makes later log lines carry `client=claude-code`.
  - A client name with spaces, quotes or control characters is reduced to the allowed set and capped at 48 chars.
  - A successful read logs `result=ok waited=0`.
  - A `manifest_denied` call logs `result=manifest_denied`.
  - `omaseal stats` counts an MCP read written in the new format.
- **Verification:** `omaseal logs --json` shows one line per MCP call with all five fields.

### U3. Cross-process unlock coordinator

- **Goal:** one component decides whether to prompt, shows at most one prompt per store, applies cooldowns, and reports outcomes to every waiter across processes.
- **Requirements:** R2, R4, R8, R9, R10, R11; KTD2, KTD5, KTD6, KTD7.
- **Dependencies:** U1.
- **Files:** `engine/unlockdemand.go` (new), `engine/notify_linux.go` (new), `engine/notify_other.go` (new), `engine/unlockdemand_test.go` (new).
- **Approach:**
  1. State file and lock file live in the agent runtime dir with 0600 modes; the state file is written atomically.
  2. A request first checks can-prompt (KTD7) and cooldown; then tries the non-blocking lock. The winning process writes the pending state with its pid and the absolute deadline, sends the notification, and starts the prompt loop (3 tries) on a detached goroutine per KTD2; that goroutine performs the unlock (KTD5) and records the outcome and any cooldown.
  3. Every caller, including the one in the winning process, waits by polling every 250 ms for a live native session, a recorded outcome, its own wait limit (KTD4) or cancellation.
  4. If the pending state names a pid that no longer exists, a waiter takes the lock and prompts again under the original deadline without a cooldown; a pending state past its deadline is treated as Idle.
  5. Prompt and notification text come only from the KTD5 sanitized parts.
  6. Function seams for the prompt, notification, clock, pid liveness and can-prompt check keep tests display-free.
- **Execution note:** Build the state machine test-first against the seams; it is the security boundary of this change.
- **Patterns to follow:** `promptLock` in `engine/providers.go`; seams in `presence.go` and `guiprompt_test.go`; session files in `nativestore.go`.
- **Test scenarios:**
  - Covers AE1. A correct passphrase from the fake prompt unlocks: native session and agent session exist with equal expiry.
  - Covers AE2. Two requests in parallel (separate coordinator instances sharing a temp runtime dir) result in exactly one prompt call and both receive ok.
  - A request while another process holds the lock and then unlocks returns ok without calling the prompt.
  - Covers AE4. A declined prompt records a 5-minute cooldown; a request 2 minutes later returns `unlock_declined` with about 180 s remaining and does not prompt.
  - A prompt that runs past the deadline returns `unlock_timeout` and records a 60 s cooldown; a request 20 s later returns `unlock_timeout` with about 40 s remaining and does not prompt.
  - Three wrong passphrases end the prompt as declined and start the 5-minute cooldown.
  - Covers AE5. `SSH_CONNECTION` set returns `unlock_unavailable` without prompting even with `WAYLAND_DISPLAY` set.
  - A fresh screen-locked marker returns `unlock_unavailable` without prompting.
  - A marker older than 10 s with the lock-state probe reporting unlocked is ignored and the prompt shows.
  - The caller that started the prompt stops waiting (cancel or 50 s limit) and the prompt still completes; a later caller receives ok.
  - The holder pid is reported dead while a second coordinator instance waits: the second instance takes over, the prompt seam is called once more, and no cooldown is recorded for the takeover.
  - A hostile claimed client name and secret name (newlines, quotes, markup, 500 chars) reach the prompt and notify seams only in sanitized, capped form.
  - A notification failure still shows the prompt and the unlock succeeds.
  - A leftover pending state past its deadline from a dead process does not block a new prompt.
  - State and lock files are created 0600.
- **Verification:** the coordinator tests pass under `-race`, and no test needs a display or D-Bus session.

### U4. Unlock on demand in omaseal_get and omaseal_resolve

- **Goal:** reads that hit a locked store or session wait on the coordinator and resume, returning the secret or a named outcome.
- **Requirements:** R1, R3, R5, R6, R7; KTD1, KTD4.
- **Dependencies:** U1, U2, U3.
- **Files:** `engine/mcp.go`, `engine/errors.go`, `engine/mcp_unlock_test.go` (new).
- **Approach:**
  1. After the KTD1 gates pass except for lock state (`agent_unauthorized` or native `locked`), call the coordinator with the client name, tool and target.
  2. Choose the wait from KTD4 (full window, 50 s pending return, or the env override).
  3. On ok, rerun the full gate chain and read; on any other outcome return its named code.
  4. Add the new codes to the error code set so `toolErrorResp` renders them; agent-facing messages carry no shell commands (R14).
- **Patterns to follow:** existing `CheckAgentOperation` and `storeGet` calls; error code constants in `engine/errors.go`.
- **Test scenarios:**
  - Covers AE1. Locked store, fake prompt returns the right passphrase: the call returns the secret and logs `result=ok` with a nonzero `waited`.
  - Covers AE3. DENY secret on a locked store returns `manifest_denied` and the prompt seam is never called.
  - Mode lock returns `agent_locked` and never calls the prompt.
  - A Codex client (`clientInfo.name` codex) returns `unlock_pending` at the 50 s mark while the prompt seam is still open; a retry then receives ok when the fake prompt completes.
  - A Claude Code client waits past 50 s and receives ok.
  - Cancelling the request mid-wait returns nothing for that id and leaves the prompt up for another waiter.
  - An unlocked store returns the secret with no coordinator call at all.
- **Verification:** an agent-facing error never contains `omaseal agent unlock` or any other command string (asserted in U5's lint test).

### U5. Agent-facing wording and status fields

- **Goal:** agents are told to call `omaseal_get` and wait, and can read lock and request state from `omaseal_status`.
- **Requirements:** R13, R14, R5; KTD9.
- **Dependencies:** U4, U9.
- **Files:** `engine/mcp.go`, `engine/agent.go`, `engine/cli_stable_test.go`, `engine/mcp_wording_test.go` (new).
- **Approach:**
  1. Rewrite the server instructions and tool descriptions: use secrets through `omaseal_run` (U8); if the store is locked the owner is asked and the call waits; on `unlock_pending` retry once; on `unlock_declined` or `unlock_timeout` tell the user briefly and continue without the secret; under the inject policy `omaseal_get` answers `use_inject`.
  2. Add the KTD9 fields to the status JSON shared by `omaseal_status` and `agent status --json`.
  3. Update the two key-set stability tests to the new key set.
- **Test scenarios:**
  - The server instructions and every tool description contain no "run `omaseal" or "tell the user to run" phrase.
  - Every agent-facing error message for the new codes contains no command string.
  - With a pending request, `omaseal_status` shows `unlock_pending: true`.
  - During a cooldown, `cooldown_remaining_s` is positive; with none it is 0.
  - `agent status --json` keys equal the previous set plus the three new keys.
- **Verification:** the stability tests pass with the deliberate key-set update.

### U6. Ship the lock watcher and login unlock unit

- **Goal:** screen lock locks OmaSeal and marks the screen locked, and login offers one unlock prompt, on any machine installed from the repo.
- **Requirements:** R15, R10.
- **Dependencies:** U3 (screen-locked marker path).
- **Files:** `contrib/omaseal-lock-watch` (new), `contrib/omaseal-lock-watch.service` (new), `contrib/omaseal-login-unlock.service` (new), `install.sh`, `engine/svcfiles_test.go`, `README.md`, `docs/harness-fit.md`.
- **Approach:**
  1. The watcher polls the lock state, runs `omaseal agent lock` on lock, rewrites the screen-locked marker on every poll while locked (KTD7 freshness), and removes it on unlock.
  2. The login unit runs `omaseal agent unlock` once after `graphical-session.target`; dismissing it is fine.
  3. `install.sh` installs and enables both user units; uninstall removes them.
  4. Document the pending-return behavior and the Codex pairing (`tool_timeout_sec = 150` with `OMASEAL_MCP_WAIT_SECONDS = 120`, per KTD4) in `docs/harness-fit.md`.
- **Execution note:** Mostly packaging; prefer an install smoke check over unit coverage.
- **Patterns to follow:** `contrib/omaseal-provider.service`; the drift test in `engine/svcfiles_test.go`.
- **Test scenarios:**
  - The drift test confirms each shipped unit's `ExecStart` points at the installed binary path.
  - The watcher script passes `shellcheck` and exits cleanly when no lock-state command exists.
- **Verification:** a fresh `install.sh` run on a test user lists both units as enabled.

### U7. Dialogs that say what they ask for

- **Goal:** every OmaSeal dialog names what it is asking for in its title or field label.
- **Requirements:** R19, R9; KTD12.
- **Dependencies:** none (owns `guiprompt.go` and `asksave.go`).
- **Files:** `engine/guiprompt.go`, `engine/asksave.go`, `engine/agent.go` (unlock prompt call only), `engine/guiprompt_test.go`, `engine/asksave_test.go`.
- **Approach:**
  1. Extend the prompt request with title and field label; keep the existing description; escape all three the same way.
  2. Pass KTD12's texts from ask-save and `agent unlock`; U3 passes the unlock-on-demand text through the same request.
- **Patterns to follow:** the scripted pinentry fakes in `guiprompt_test.go`.
- **Test scenarios:**
  - ask-save for `openrouter/default` sends `SETTITLE OmaSeal: save secret` and `SETPROMPT openrouter/default:` to pinentry.
  - zenity receives the same title and a text that starts with the secret name.
  - A title or label containing `%`, newline or control characters is escaped, and the Assuan exchange still succeeds.
  - `agent unlock` sends `SETTITLE OmaSeal: unlock`.
- **Verification:** an ask-save dialog shows the secret's name in its title area on pinentry and zenity.

### U8. Inject secrets into a command with omaseal_run

- **Goal:** agents run a command with named secrets in its environment and get back only the exit code and scrubbed output.
- **Requirements:** R16, R17, R12; KTD10.
- **Dependencies:** U4.
- **Files:** `engine/mcp.go`, `engine/mcprun.go` (new), `engine/run.go` (extract the shared injection helper if needed), `engine/mcprun_test.go` (new).
- **Approach:**
  1. Register `omaseal_run` with a JSON schema: `command` (array of strings, required, non-empty), `env` (object, required), `cwd` (string), `timeout_s` (integer).
  2. For each env entry, validate the variable name with `validEnvName` and resolve the secret through the U1 chain and U4 wait; any failure aborts before the command starts, naming the first failing secret and its code.
  3. Run the command without a shell, with the parent environment plus the injected variables, under the timeout; kill the process group on timeout.
  4. Scrub and cap output per KTD10; return exit code, `timed_out`, stdout, stderr.
  5. Log per KTD8 with `tool=omaseal_run`, the command's base name, the secret names and the exit code.
- **Execution note:** Start with failing tests for "value never appears in result"; that is the property this unit exists for.
- **Patterns to follow:** `engine/run.go` (`envBindings`, `runRef`, process handling); `callMCPTool` gate chain from U1.
- **Test scenarios:**
  - `command ["sh","-c","printf %s \"$TOKEN\""]` with `TOKEN` bound to a stored secret returns exit 0 and stdout `***`; the raw value appears nowhere in the response JSON.
  - The same command echoing the value with surrounding spaces is still scrubbed.
  - A DENY secret in `env` returns `manifest_denied` and the command never runs (a marker file it would create does not exist).
  - An invalid variable name returns `invalid_input` before any secret is resolved.
  - A command that sleeps past `timeout_s` is killed and returns `timed_out: true`.
  - Output over 64 KiB is truncated with a marker and stays scrubbed across the cut.
  - On a locked store the call waits on the coordinator like a read and runs after unlock (fake prompt).
  - The log line names the secret names and the command base name, never the values or full argv.
- **Verification:** no test can find an injected value anywhere in a tool result.

### U9. Inject-only agent reads

- **Goal:** the owner can switch agents to inject-only, so MCP reads refuse and point at `omaseal_run`.
- **Requirements:** R18; KTD11.
- **Dependencies:** U8.
- **Files:** `engine/agent.go`, `engine/mcp.go`, `engine/cli.go`, `engine/agent_test.go`, `engine/mcp_policy_test.go`, `docs/harness-fit.md`.
- **Approach:**
  1. Add `agent_reads` to the policy with `direct` as default; `omaseal agent reads inject|direct` sets it, gating `direct` with `requirePresenceStrict`.
  2. In `callMCPTool`, under `inject`, `omaseal_get` and `omaseal_resolve` return `use_inject` before any store access.
  3. Report the policy in status output (alongside KTD9's fields).
  4. Document the client deny rules for Claude Code (`Bash(omaseal get:*)`, `Bash(omaseal reveal:*)`, `Bash(omaseal getver:*)`, `Bash(omaseal resolve:*)`, and the MCP get/resolve tools) and Codex (`enabled = false` for those tools) in `docs/harness-fit.md`.
- **Test scenarios:**
  - With `agent_reads: inject`, MCP `omaseal_get` returns `use_inject` and the store seam is never called.
  - `omaseal_run` still works under `inject`.
  - `omaseal agent reads direct` without presence is refused; with the presence seam confirming, it sets `direct`.
  - `omaseal agent reads inject` needs no presence (it tightens).
  - The CLI `omaseal get` in a terminal is unaffected by the policy.
- **Verification:** `omaseal agent status --json` shows `agent_reads`, and an agent read under `inject` is refused with `use_inject`.

---

## Verification Contract

| Gate | Command | Applies to |
|---|---|---|
| Unit tests | `cd engine && go test ./...` | every unit |
| Race check | `cd engine && go test -race ./...` | U1, U3, U4 |
| Format | `gofmt -l engine` prints nothing | every unit |
| Vet | `cd engine && go vet ./...` | every unit |
| macOS build | `cd engine && GOOS=darwin GOARCH=arm64 go build ./...` | U3 (build-tagged notify files) |
| Shell lint | `shellcheck contrib/omaseal-lock-watch` | U6 |
| CI | the repo's GitHub Actions `test`, `test-arm64`, `build-macos` | the PR |

---

## Definition of Done

- All R-IDs are met and every AE has a passing test that names it.
- No path can prompt for a DENY secret, in mode lock, without a graphical session, over SSH, or while the screen is locked.
- No agent-facing string tells the user to run a command.
- The verification gates above pass locally and in CI.
- Abandoned or experimental code from approaches that did not pan out is removed from the diff.

---

## Appendix

### Sources

- MCP spec: progress notifications may reset client timeouts but need not; clients must enforce a maximum timeout; form elicitation must not collect passwords (modelcontextprotocol.io specification, 2025-11-25 revision).
- Codex CLI `tool_timeout_sec` default 60 s (Codex config docs); Claude Code MCP tool timeout defaults to hours (Claude Code MCP docs); Cursor reportedly ~60 s.
- `org.freedesktop.Notifications.Notify` (freedesktop Desktop Notifications spec 1.2); action support varies by daemon, so the notification is alert-only.
- OWASP MFA fatigue guidance: rate limits and naming the requester.
- pinentry: GUI flavours need `WAYLAND_DISPLAY`/`DISPLAY` and the session bus; a pinentry timeout looks like Cancel.
