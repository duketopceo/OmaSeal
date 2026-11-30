---
title: Store reads as locked over SSH because the shell has no XDG_RUNTIME_DIR
date: 2026-11-29
category: runtime-errors
module: engine
problem_type: runtime_error
component: backend
symptoms:
  - "omaseal get from an SSH or headless shell fails with code locked while the store is unlocked in the desktop session"
  - "the same read succeeds after exporting XDG_RUNTIME_DIR=/run/user/$UID"
  - "in agent mode ask, agents get agent_unauthorized and keep asking the owner to run omaseal agent unlock"
root_cause: config_error
resolution_type: code_fix
severity: high
tags: [native-store, xdg-runtime-dir, ssh, headless, session, agent-unlock, dbus]
---

# Store reads as locked over SSH because the shell has no XDG_RUNTIME_DIR

## Problem

The owner unlocked OmaSeal in the desktop session, but an agent running from an SSH or headless shell still got `locked` (or `agent_unauthorized` in ask mode) and asked the owner to unlock again. Unlocking again never helped, because the shell was looking for the unlock in the wrong place.

## Symptoms

- `omaseal get` from SSH returns `store locked (code: locked)` while the panel shows the store unlocked.
- Exporting `XDG_RUNTIME_DIR=/run/user/$UID` (and `DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus`) makes the same read succeed.

## What Didn't Work

- Treating it as a D-Bus problem. On the native backend, reads never touch the session bus; the bus variable only matters for backend `secretservice` and the provider checks. The variable that decides the native outcome is `XDG_RUNTIME_DIR`.
- Fixing only the native locked error. In ask mode the agent-session gate (`CheckAgentOperation` in `engine/agent.go`, and the manifest-ASK gate in `engine/mcp.go`) runs before the store is touched, so agents were still told `agent_unauthorized` first.

## Solution

The unlock state lives in the agent runtime dir: the native session files (`native-session.json` / `.age`) and the agent-session expiry file. `agentRuntimeDir()` in `engine/agent.go` uses `$XDG_RUNTIME_DIR/omaseal` and falls back to `/tmp/omaseal-<uid>` when the variable is unset, so a shell without it finds no session.

The fix (PR for release v0.7.1, branch `fix/one-unlock`):

- `engine/sessionenv.go` `recoverSessionEnv()` runs first in `main()`. When `XDG_RUNTIME_DIR` is unset on Linux it adopts `/run/user/<uid>` only if that path is a real directory owned by the current uid and not group- or world-writable; when `DBUS_SESSION_BUS_ADDRESS` is unset it adopts `$XDG_RUNTIME_DIR/bus` only if that is a socket owned by the uid. A variable that is already set is never overwritten.
- When logind is present but no usable runtime dir exists, the native locked path, the ask-mode agent gate, and the manifest-ASK gate return `session_unreachable` instead of `locked` / `agent_unauthorized` (`lockedOrUnreachable`, `unauthorizedOrUnreachable`). A Secret Service connect failure with no reachable bus returns the same code. The notify-locked hook does not fire for it.
- `omaseal doctor` has a `session-env` row naming where each variable came from.

## Why This Works

Setting the process environment once, before any path or bus is resolved, fixes every consumer at once: `agentRuntimeDir`, `svcConnect`, godbus's session bus for the secretservice backend, and child processes. The ownership checks keep the fallback from adopting a directory or socket another user controls. The distinct code tells agents the truth: the store may already be unlocked, so asking for another unlock is wrong.

## Prevention

- Any new "is the store locked?" decision must route through `lockedOrUnreachable()` / `unauthorizedOrUnreachable()`, including gates that run before the store.
- Run the engine test suite on an isolated bus, as CI does. `go test ./...` in `engine/` includes keyring tests that dial the real session bus (on a developer machine, the running omaseal provider):

  ```sh
  T=$(mktemp -d); mkdir -p $T/home/.local/share/keyrings $T/run; chmod 700 $T/run
  env -u DBUS_SESSION_BUS_ADDRESS HOME=$T/home XDG_RUNTIME_DIR=$T/run \
    XDG_DATA_HOME=$T/home/.local/share XDG_CONFIG_HOME=$T/home/.config \
    GOPATH=$(go env GOPATH) GOCACHE=$(go env GOCACHE) GOMODCACHE=$(go env GOMODCACHE) \
    dbus-run-session -- bash -c 'echo ci-password | gnome-keyring-daemon --unlock >/dev/null; go test ./...'
  ```

- A test that calls `UnlockAgent` on the default `ssStore` must stub `unlockKeyringCollection`; `setupAgentEnv` in `engine/agent_test.go` does this.

## Related Issues

- Plan: `docs/plans/2026-11-29-2023-fix-one-unlock-plan.md`
- Design note: `docs/design/native-store.md`, section "One unlock, unreachable sessions, and screen-lock opt-out"
