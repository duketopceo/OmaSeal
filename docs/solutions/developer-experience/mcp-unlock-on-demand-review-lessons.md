---
module: engine-mcp
date: 2026-11-28
problem_type: developer_experience
component: backend
severity: medium
applies_when:
  - adding an MCP tool that runs a command or reads secrets on the agent's behalf
  - filtering agent-facing text with a substring heuristic
  - starting a goroutine or child process whose lifetime must not outlive the MCP stream
  - routing an error code to a recovery path that only one backend supports
tags:
  - mcp
  - unlock-on-demand
  - omaseal-run
  - agent-wording
  - process-lifecycle
  - flock
related_components:
  - unlock_coordinator
---

# Unlock on demand: five things the review caught that the tests did not

## Context

The unlock-on-demand branch (U1-U9) passed its full headless suite, then a
six-lens review plus an independent cross-model pass confirmed one P0 and six
P2 defects. Each one is a pattern worth checking before the next MCP feature.

## Lessons

1. **A tool that runs an agent-chosen argv is an exec lane, not a secret
   wrapper.** `omaseal_run` scrubs only the injected values. The child inherits
   the server environment and the live native session, so
   `["omaseal","get","<denied>"]` prints a DENY secret unscrubbed, outside the
   client's Bash permission rules. Gate the program, not just the secrets
   (owner allowlist, closed by default), and never call inject-only a
   confidentiality boundary.

2. **Substring heuristics eat your own vocabulary.** The "no shell command in
   agent help" filter matched `"run "`, which every `omaseal_run ...` hint
   contains, so correct guidance was replaced with "continue without it". Test
   that the help for each named code survives the filter, not only that no
   command text appears.

3. **Route a recovery path only where the backend supports it.** Sending every
   `agent_unauthorized` to the unlock coordinator turned the default
   secretservice backend's answer into a false `unlock_unavailable` ("no
   graphical session"). Check `nativeStoreSupportsUnlock()` before awaiting.

4. **Classify failures by cause, not by "not success".** Every prompter error
   was recorded as an owner decline with a 5-minute cooldown. Only an explicit
   cancel is a decline; any other prompter failure is `unlock_unavailable`
   (short hold).

5. **A detached goroutine plus a GUI child outlives the process that holds
   the lock.** On stdin EOF the MCP process exited, the kernel released the
   flock, the zenity child stayed on screen, and the next request took over and
   opened a second dialog. Derive prompt contexts from a lifecycle context that
   `serveMCP` cancels and waits on, and give GUI children `Setpgid` plus
   `Pdeathsig` on Linux.

## Also: gates must be re-tested after a wait

The design reruns every gate after the unlock wait, but no test changed policy
while the prompt was open, so dropping the rerun would have stayed green. Any
"wait, then re-check" flow needs a test whose wait mutates the state the
re-check reads.
