---
title: "Lock-on-lock watcher and locked-hit notify - Plan"
type: feat
date: 2026-11-29
artifact_contract: ce-unified-plan/v1
artifact_readiness: implementation-ready
product_contract_source: ce-plan-bootstrap
execution: code
---

# Lock-on-lock watcher and locked-hit notify - Plan

Depth: Standard. Engine scope: a core, cross-platform "Apple Keychain"
session model — unlock once, stay unlocked until the machine locks or
sleeps, plus a notification when a caller hits a locked vault.

## Goal Capsule

- **Objective:** unlocked sessions survive use but are dropped the moment
  the machine locks, idles to screen-lock, or sleeps — on Linux and macOS
  alike — and a locked hit can ping the operator to unlock.
- **Authority:** this plan's Product Contract owns behavior; KTDs own
  mechanism. `engine/` conventions (per-file `//` doc comments, `WriteLog`,
  `newError`/`code` pattern, XDG helpers) govern style.
- **Stop conditions:** platform watcher cannot observe lock events on a
  target OS without escalating privileges; `notify_locked_cmd` semantics
  cannot be made safe under a locked store (secret URL unavailable).
- **Execution profile:** mixed Go (engine) + Swift (`omaseal-presence`
  watch mode) + packaging units (systemd user unit, launchd plist).
- **Tail ownership:** ce-work / lfg ships the branch; unit-level
  verification gates apply per Definition of Done.

## Product Contract

### Summary

OmaSeal's agent/native sessions today expire on a wall-clock window
(`session_minutes`, `keep_alive`, `max_unlock_hours` cap) but ignore the
OS's own security boundary: screen lock and suspend. The provider daemon
already relocks its vault on logind events (`engine/svclock.go`, U1 in
that work); CLI-seeded sessions — the common path on Omarchy and macOS —
have no equivalent, and nothing tells the operator when an agent hit a
locked vault. This plan makes lock-on-lock and locked-ping core engine
features, not OS-specific bolt-ons: a `omaseal agent watch` supervisor
command (one binary, per-platform event source) plus a
`notify_locked_cmd` hook in config.

### Problem Frame

On Omarchy (Hyprland) and macOS, `omaseal agent unlock` seeds a session
that outlives `loginctl lock-session`, suspend, and lid-close — the exact
moments a secrets vault should drop its keys. Apple Keychain semantics
lock the vault with the machine; OmaSeal only offers a timer. On the
companion ask: when a cron job or agent hits `code=locked` at 3 AM, the
failure is silent — the operator finds out hours later. A configured
notify command (e.g. an `ntfy` publish) turns that into an actionable
ping, and `omaseal agent unlock`/`omaseal-unlock` from a phone or laptop
closes the loop.

### Requirements

Watcher (`omaseal agent watch`):

- R1. A long-running `omaseal agent watch` command watches OS lock/sleep
  events and calls the existing unified lock path (`clearAgentSession`)
  on each event — wiping native session, agent session, and the
  unlock-epoch marker, exactly as `agent lock` does today.
- R2. On Linux the watcher subscribes to logind `PrepareForSleep` and the
  caller's own logind `Session.Lock`, mirroring `engine/svclock.go`'s
  match-signal approach, including the sleep delay inhibitor so the
  relock completes before the machine actually sleeps.
- R3. On macOS the watcher execs the sibling `omaseal-presence` helper in
  a new `--watch` mode, which prints one event line (`lock`, `unlock`,
  `sleep`) per `com.apple.screenIsLocked`/`IsUnlocked` distributed
  notification and `NSWorkspace.willSleepNotification`; each `lock` or
  `sleep` line triggers the R1 lock path.
- R4. When no watch mechanism is available (no system bus, helper absent,
  unsupported OS), the watcher exits nonzero with a logged, specific
  reason — supervisors restart it or an operator sees why; it never
  silently idles.
- R5. The watcher is installed via shipped units:
  `contrib/systemd/omaseal-lockwatch.service` (user unit, Omarchy path,
  `Restart=on-failure`) and `contrib/launchd/` plist for macOS
  (`KeepAlive`). Installing is optional and documented; nothing auto-runs
  without the user's unit.

Locked-hit notify:

- R6. When the engine constructs an error with code `locked` or
  `agent_locked`, and `notify_locked_cmd` is configured, it runs that
  shell command (bounded 5s timeout, detached, no shell interpolation of
  secret material — the command is a literal user-configured string run
  via `sh -c`).
- R7. Notifications are debounced by a state file
  (`$XDG_STATE_HOME/omaseal/notify-lock.json` fallback
  `~/.local/state/omaseal/`) recording last-fire unix time; default
  cooldown 15 minutes, overridable by `notify_cooldown_minutes`.
- R8. Notify is off by default — absent `notify_locked_cmd` means zero
  behavior change, zero spawned processes, and no new errors on any
  existing path.
- R9. Notify failures are logged via `WriteLog` and never surface to the
  caller — a locked error must still return its original code, never a
  notify error.

### Success Criteria

- `omaseal agent unlock` on Omarchy, then `loginctl lock-session`, then
  `omaseal get` → `code=locked` (session dropped at lock, not at timer).
- Same on macOS via screen lock (Corner/Button or Ctrl-Cmd-Q).
- With `notify_locked_cmd` set to a logging script, a locked `omaseal
  get` fires the command once, and repeat hits within 15 min fire none.
- Headless server (`allow_ungated`, no logind session for the CLI): the
  watch unit reports "no mechanism" and exits — timer expiry remains the
  boundary there, which is the intended degradation.
- All existing tests still pass; new Go code has unit coverage for
  debounce, config parsing, and watch-event dispatch (event source
  mocked).

### Scope Boundaries

- **Out of scope:** Windows lock events (no engine presence there yet);
  idle-time thresholds beyond the OS's own lock; biometric/Touch ID
  changes; rewriting `svclock.go`'s provider-daemon watch (it stays —
  U2 below reuses its pattern, the daemon keeps its own lifecycle).
- **Deferred to follow-up work:** auto-spawning a watcher on unlock (the
  unit model covers it); per-agent notify routing; notify on `agent`
  quota/permission codes beyond `locked`/`agent_locked`; a `jev`/webhook
  formal transport (the `sh -c` command covers all transports already).
- **Non-goal:** "idle" detection independent of screen lock. Apple
  Keychain semantics = machine lock; OmaSeal follows the OS lock event,
  not a second idle heuristic.

## Planning Contract

### Key Technical Decisions

- KTD1. **One `agent watch` verb, per-platform source, shared sink.** A
  new long-running `omaseal agent watch` command calls `watchLockEvents`
  (platform-specific) with `onLock = unified lock path`. Linux reuses the
  logind subscription shape from `svclock.go`; macOS reuses
  `omaseal-presence` as the event source; a stub returns
  `errLockwatchUnavailable` elsewhere. Rationale: this is the core
  feature the user asked for — not a macOS-only branch — and the shared
  sink (`clearAgentSession` + policy handling identical to `LockAgent`)
  keeps "locked" semantics identical across OSes.
- KTD2. **macOS event source lives in the existing Swift helper as
  `--watch`, not a new binary.** `omaseal-presence` already owns the
  trusted-helper contract (code signing check, sibling-binary discovery
  via `presenceHelperCandidates`). Adding a `--watch` mode that prints
  event lines keeps one signed helper, one discovery path, and lets the
  Go side stay plain `exec + bufio.Scanner` — no cgo, no runloop in Go.
- KTD3. **Notify hook lives at error construction, not at each callsite.**
  `newError` gains a best-effort `maybeNotifyLocked(code)` call for
  `locked`/`agent_locked`; a no-config fast-path keeps it zero-cost.
  Rationale: future `locked` sites inherit the ping automatically; a
  per-callsite hook would miss new locked surfaces (the MCP path doesn't
  go through `printError`). `session-settled: user-directed — chosen over
  per-callsite hooks: one choke point cannot miss future locked paths.`
- KTD4. **Notify config is plaintext in `config.json`, not a secret ref.**
  `notify_locked_cmd` (shell command string) + `notify_cooldown_minutes`
  land in `omasealConfig`. The notify URL/command cannot live in the
  store — the store is locked when the hook fires; config.json (0600)
  is the right tier for a non-secret command string.
- KTD5. **Debounce is a JSON state file, not in-memory.** `notify-lock.json`
  under the state dir survives CLI exit; cooldown defaults 15 min. A
  lockfile is unnecessary — last-write-wins is fine for a timestamp.

### High-Level Technical Design

```mermaid
flowchart LR
  subgraph watch[omaseal agent watch]
    direction TB
    L[Linux: logind signals<br/>PrepareForSleep + Session.Lock]
    D[macOS: omaseal-presence --watch<br/>screenIsLocked / willSleep]
    O[other: unavailable → exit 2]
    L & D -->|event| LOCK[clearAgentSession + policy→ask<br/>same path as agent lock]
  end
  subgraph notify[locked-hit notify]
    direction TB
    NE[newError code=locked/agent_locked]
    NE --> CHK{notify_locked_cmd set?}
    CHK -- no --> PASS[return error unchanged]
    CHK -- yes --> DEB{last fire > cooldown?}
    DEB -- no --> PASS
    DEB -- yes --> SH[sh -c cmd, 5s bound] --> LOG[WriteLog result]
  end
```

Two triggers, one sink: every platform funnels events into the existing
`clearAgentSession` wipe; every locked error funnels through one
debounced notify hook.

### Assumptions

- `clearAgentSession()` is safe to call from a watch process that never
  selected a backend — it already handles the no-native-store branch
  (agent.go wipe path).
- `omaseal-presence` is re-signed/deployable as part of the normal build
  (`macos/` is already in-tree; the helper ships beside the binary and
  inside OmaSealBar.app).
- The `--watch` helper mode needs no entitlements beyond what the signed
  helper already has — `DistributedNotificationCenter` observation is
  unsandboxed-safe for an ad-hoc/signed CLI helper.
- Debounce writing may collide across concurrent CLI calls — acceptable
  (worst case: one extra notify on a rare same-second hit).
- Policy-mode handling in the watch sink mirrors `LockAgent` (demote
  `open` → `ask`) so a lock event cannot leave mode `open` ungated.

## Implementation Units

### U1. Engine: `watchLockEvents` abstraction + `agent watch` verb

**Goal:** A `omaseal agent watch` command that blocks on OS lock/sleep
events and relocks sessions; platform source is build-tagged.

**Requirements:** R1, R4, R5

**Dependencies:** none

**Files:**
- `engine/lockwatch.go` — shared contract, `errLockwatchUnavailable`,
  `agentWatch()` entry that resolves the onLock callback and runs the
  platform watcher with logging
- `engine/lockwatch_linux.go` — logind implementation (mirrors
  `svclock.go`: `AddMatchSignal` for `PrepareForSleep` + own-session
  `Lock`, delay inhibitor, signal loop)
- `engine/lockwatch_darwin.go` — exec `omaseal-presence --watch` via the
  existing `presenceHelperCandidates` discovery + trust check; scan
  stdout lines; `lock`/`sleep` → onLock; helper death → error return
- `engine/lockwatch_other.go` — build-tagged stub returning
  `errLockwatchUnavailable`
- `engine/cli.go` — register `{path: "agent watch", short: "Watch OS lock
  events and relock sessions"}` next to `agent lock`
- `engine/agent.go` — extract the lock sink (clearAgentSession +
  open→ask demote) so both `LockAgent` and the watcher share it verbatim

**Approach:**

1. Extract a `lockAllSessions(reason)` helper from `LockAgent`'s body —
   `LockAgent` keeps printing, the watcher calls the helper and logs via
   `WriteLog` only (a watcher's stdout goes nowhere).
2. `agentWatch()` resolves the sink, calls `watchLockEvents(ctx, sink)`;
   on `errLockwatchUnavailable` print the specific reason + exit 2.
3. Linux: open system bus, subscribe `PrepareForSleep` + `Session.Lock`
   on own session object (same `GetSessionByPID` resolution as
   `svclock.go`), take the sleep delay inhibitor, loop signals. On
   PrepareForSleep(true) or Lock → sink; on PrepareForSleep(false) →
   re-arm inhibitor. Failure modes mirror `watchLogind`'s logged-skip
   style, but exit nonzero instead of degrading (a supervisor restarts
   it; a silent-idle watcher is worse than none — R4).
4. macOS: locate helper, `exec` with `--watch`, `bufio.Scanner` on
   stdout; `lock`/`sleep` → sink; `unlock` → log only. EOF/helper exit →
   return the exit code so the supervisor restarts.
5. Stub: build-tag default for windows/other → unavailable error.

**Patterns to follow:** `svclock.go` signal-matching + inhibitor flow
(U1 of that work — the code shape is proven); `presence_macos.go` helper
discovery/trust; `agent.go` `LockAgent` body for the sink.

**Test scenarios:**
- `watchLockEvents` on a stub platform returns `errLockwatchUnavailable`
  (build a test hook injecting the stub on linux/darwin).
- Sink extraction: after `lockAllSessions`, agent session file, native
  session dir, and unlock-epoch are all absent (temp HOME test env,
  matching `agent_test.go` patterns).
- macOS event dispatch: feed a fake `--watch` helper (test seam, e.g.
  `watchHelperRunFunc`) emitting `lock`/`unlock`/`sleep` lines → sink
  called exactly twice, in order.
- `agent watch` verb registered and dispatches (extend
  `cli_stable_test.go`).

**Verification:** `go build ./engine && go test ./engine -run 'Lock|Watch|CLI'` — plus a real run: `omaseal agent unlock` then `omaseal
agent watch` in another terminal, `loginctl lock-session` (Linux) or
screen lock (macOS) → subsequent `omaseal get` fails `code=locked`.

### U2. macOS helper: `--watch` event mode

**Goal:** `omaseal-presence --watch` streams OS lock/unlock/sleep events
to stdout for the Go watcher to consume.

**Requirements:** R3

**Dependencies:** none (parallel with U1; the Go side mocks it)

**Files:**
- `macos/Sources/omaseal-presence/main.swift` — add `--watch` argument
  branch before the existing `--reason` parse; register
  `DistributedNotificationCenter` observers for
  `com.apple.screenIsLocked` / `com.apple.screenIsUnlocked` and
  `NSWorkspace.shared.notificationCenter` for `willSleepNotification`;
  print `lock`/`unlock`/`sleep` per event; `RunLoop.main.run()`.
- `macos/Package.swift` — no change expected (same target; verify deps).

**Approach:**

- `--watch` mode prints one lowercase event word per line, flushes
  (`FileHandle.standardOutput` + explicit flush — Swift `print` in a
  runloop binary may buffer).
- Keep `--reason` mode untouched (single-shot presence gate unchanged).
- No new entitlements — same helper binary, same signing.

**Test scenarios:**
- Swift-side: mode parses; `--watch` with unknown extra arg → exit 2
  usage (Swift testing target already exists in `macos/Tests/` — add
  argument-parse coverage there; event delivery itself is manual-verify).
- Manual: run `--watch`, lock screen → `lock` on stdout; unlock →
  `unlock`; close lid → `sleep` (or `willSleepNotification` fires).

**Verification:** `swift build` in `macos/`; helper exits 2 on bad args,
streams lines on real lock/sleep on this Mac.

### U3. Config + notify hook for locked hits

**Goal:** `notify_locked_cmd` + `notify_cooldown_minutes` in `config.json`
fire a debounced shell command whenever the engine builds a `locked` or
`agent_locked` error.

**Requirements:** R6, R7, R8, R9

**Dependencies:** none (independent of U1/U2)

**Files:**
- `engine/config.go` — two new `omasealConfig` fields + doc comments
- `engine/errors.go` — `newError` calls `maybeNotifyLocked(code)` on
  `locked`/`agent_locked`
- `engine/notifylock.go` — `maybeNotifyLocked`: load config, fast-return
  when unset; read `notify-lock.json` timestamp; cooldown check; run
  `sh -c cmd` with 5s `context.WithTimeout`, `WriteLog` outcome; write
  timestamp (0600).
- `engine/notifylock_test.go` — unit coverage
- `docs/` — one-line doc note in the native-store or agent doc (whichever
  documents `agent.json`/config fields today)

**Approach:**

1. Config fields: `notify_locked_cmd string` +
   `notify_cooldown_minutes int` (0 → default 15). Save/load already
   round-trips new fields (check `config.go` unmarshal ignores missing).
2. `maybeNotifyLocked` never blocks the error return beyond the bounded
   command — run the command in a goroutine? No: a detached goroutine
   loses WriteLog ordering and races process exit in a CLI. Run it
   bounded-sync (≤5s) — acceptable: locked errors are rare and the
   caller already failed.
   Deviation acceptable if implementer prefers `exec.Command(...).Start()`
   + `WaitDelay` — the contract is: bounded, logged, never fatal.
3. Debounce file per-user state dir (`svcXDGDir("XDG_STATE_HOME", ...)`);
   write-after-fire ordering so a failed notify retries sooner.
4. Never surface notify errors; the original `newError` return is
   untouched.

**Patterns to follow:** `svcfiles.go` XDG helpers; `log.go` `WriteLog`;
`config.go` field + `saveConfig` pattern; `errors.go` `newError`.

**Test scenarios:**
- `notify_locked_cmd` unset → `newError("locked",...)` spawns nothing
  (seam: inject `runNotifyCmd` test double, assert not called).
- Set with fresh timestamp → fires once; second `newError` within
  cooldown → not called again; state file timestamp updated.
- Set with expired cooldown → fires again.
- Command exits nonzero/timeout → error still returns `locked` code;
  `WriteLog` captured the failure (assert via log file in temp state dir).
- `agent_locked` code fires identically.
- Cooldown 0 in config → treated as default 15min (or document explicit
  semantics; pick the least surprising: absent/0/negative = default).

**Verification:** `go test ./engine -run 'Notify|Error'` plus manual:
set `notify_locked_cmd` to `echo fired >> /tmp/omaseal-notify.log`, run a
locked `omaseal get` twice in a minute → exactly one `fired` line.

### U4. Packaging: systemd user unit + launchd plist

**Goal:** Shipped supervisor units so the watcher is a service, not a
manual foreground command.

**Requirements:** R5

**Dependencies:** U1 (the verb must exist)

**Files:**
- `contrib/systemd/omaseal-lockwatch.service` — user unit,
  `ExecStart=%h/.local/bin/omaseal agent watch`,
  `Restart=on-failure`, `RestartSec=30`, `WantedBy=default.target`
- `contrib/launchd/sh.omaseal.lockwatch.plist` — `ProgramArguments`
  `["/Users/<you>/.local/bin/omaseal","agent","watch"]`… — prefer
  `$HOME`-resolving install instructions; `KeepAlive=true`,
  `RunAtLoad=true`
- `contrib/systemd/README.md` or sibling doc — install commands
  (`systemctl --user enable --now omaseal-lockwatch`,
  `launchctl bootstrap gui/$UID` line) matching existing contrib doc
  style

**Approach:**

- Match `contrib/sync/` conventions (per-file header comment, install
  snippet in comment block).
- `Restart=on-failure` + R4's nonzero-exit contract: supervisor restarts
  a crashed watcher but a permanently-unavailable platform exits the
  unit to failed — that's the correct signal (user sees `systemctl
  --user status` failed, not a zombie).

**Test scenarios:**
- `Test expectation: none` for unit files themselves — declarative
  config; CI syntax check would require `systemd-analyze verify`/
  `plutil -lint` not guaranteed in CI; manual verify on Omarchy +
  this Mac.

**Verification:** `systemctl --user enable --now` on an Omarchy host →
`status` active; lock screen → `omaseal get` locked. launchd: bootstrap
plist → `launchctl list | grep omaseal` shows it; screen lock → same.

## Verification Contract

- `go build ./engine ./...` clean on linux + darwin (build-tag the
  platform files; `lockwatch_other.go` covers windows).
- `go test ./engine` — existing suite green (pre-existing
  `TestInjectSecretsMissing` darwin gap is out of scope), new tests for
  notify debounce, watch event dispatch, and CLI verb registration.
- `swift build` in `macos/` clean; helper `--watch` verified manually on
  this Mac (lock → `lock` line).
- `scripts/check-panel.sh` unaffected (no QML changes).
- End-to-end on an Omarchy host: unit active, screen lock kills session.
- No release gate (`release:validate`) — engine change, not release.

## Definition of Done

- `omaseal agent watch` exists, watches on Linux + macOS, exits nonzero
  with reason where unsupported.
- Lock/sleep events drop both agent and native sessions — identical
  effect to `omaseal agent lock`.
- `notify_locked_cmd` fires debounced on `locked`/`agent_locked` errors;
  unset → zero behavior change.
- systemd + launchd units ship under `contrib/` with install docs.
- All Go tests pass; new coverage on the debounce and dispatch seams.
- No abandoned-attempt code left in the diff (lfg cleanup criterion).

## Sources / Research

- `engine/svclock.go` — proven logind subscription + inhibitor pattern;
  the provider-daemon watcher this plan mirrors for the CLI path.
- `engine/agent.go` (`LockAgent`, `clearAgentSession`, `wipeAgentSession`,
  `loadAgentPolicy`, `SetAgentMode`) — the unified lock sink.
- `engine/presence_macos.go` (`presenceHelperCandidates`,
  `runPresenceHelper`) — helper discovery + trust contract for the
  `--watch` exec source.
- `engine/errors.go` (`newError`, `codeFromError`) — single choke point
  for locked codes (`locked` at `nativestore.go`, `agent_locked` at
  `agent.go`).
- `macos/Sources/omaseal-presence/main.swift` — helper entry point where
  `--watch` lands.
- `contrib/sync/omaseal-sync` + `docs/plans/2026-11-12-001-*` — contrib
  unit/doc conventions to mirror.
