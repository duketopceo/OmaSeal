# Harness Fit — putting OmaSeal where each agent actually looks

Every agent harness can reach secrets in three places: its own auth storage,
MCP server config (`command`/`args`/`env`), and the process environment.
OmaSeal fits all three without any config file holding a raw key.

## The universal mechanism: `omaseal run`

`omaseal run` materializes secrets into a child's environment at spawn:

```bash
omaseal run -e GITHUB_PERSONAL_ACCESS_TOKEN=github/token -- npx -y @modelcontextprotocol/server-github
omaseal run -e KEY=omaseal://svc/acct -e OTHER=svc2/acct2 -- my-server
```

- `-e`/`--env` is repeatable; `--env=NAME=ref` also works.
- Refs: `service/account` or `omaseal://service/account`.
- Missing secret → named error on stderr, exit 127; the child never starts.
  A *keyring failure* (locked, D-Bus gone) exits 1 with the real error —
  it is never reported as "no secret".
- Reads go through `Get` (local keyring) — no provider sweep, no GUI prompt,
  so spawned MCP servers can't block on interaction. `--resolve` opts into
  the full fallback chain for interactive use.
- The child inherits your environment plus the injected names.
- `run` replaces itself with the child via `exec(3)` — same PID, the
  child's own exit code, signals hit the real server, no orphan.

**The config holds a command, not a secret.** Nothing to interpolate, nothing
to `.gitignore`, no shell-env dependency.

## Per-harness matrix

| Harness | Config file | MCP env support | Best fit |
|---|---|---|---|
| Claude Code | `~/.claude.json`, `.mcp.json` | `env` literals + `${VAR}` | `omaseal run` wrapper; `apiKeyHelper` for Claude's own key (below) |
| Codex | `~/.codex/config.toml` | `env` literal only | `omaseal run` in `command`/`args` |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json` | `${env:NAME}` (version-flaky, needs shell env) | `omaseal run` — drops interpolation *and* the shell-env dependency |
| Devin (local) | `~/.config/devin/mcp_config.json` | `env` literals | `omaseal run`; cloud Devin can't see your keyring — use platform secrets there |
| OpenCode | `~/.config/opencode/opencode.json` | `{env:NAME}` interpolation | `omaseal run` in `command` |
| Antigravity (`agy`) | `~/.agy/mcp.json` (also reads Gemini-family `~/.gemini/config/mcp_config.json`) | `env` literals | `omaseal run` |
| Hermes | `~/.hermes/config.yaml` `mcp_servers:` (the only place Hermes loads MCP servers from; `~/.hermes/mcp.json` is not read) | `env` literals | `omaseal run` |

### Example: a GitHub MCP server, wired the OmaSeal way

```jsonc
// .mcp.json / ~/.cursor/mcp.json — works in every harness that takes command+args
{
  "mcpServers": {
    "github": {
      "command": "omaseal",
      "args": ["run", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN=github/token", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}
```

Compare with the env-block form — the key sits in the file:

```jsonc
"env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_realsecret..." }   // or "${GITHUB_PERSONAL_ACCESS_TOKEN}" — still needs it in your shell env
```

## Claude Code: `apiKeyHelper` for Claude's own key

Claude Code supports an `apiKeyHelper` setting — a command it executes whose
**stdout becomes the API key**, re-run on a TTL. OmaSeal's `get` is exactly that
contract:

```jsonc
// ~/.claude/settings.json
{ "apiKeyHelper": "omaseal get anthropic default" }
```

The key lives only in the keyring — never in `settings.json`, never in a file.
`omaseal setup` offers this wiring on machines with Claude installed.

## Codex: shared store

Codex is moving CLI auth toward the OS keyring (Secret Service) — the same
store OmaSeal wraps. Version-dependent: installs that still write
`~/.codex/auth.json` keep tokens in a file; when your Codex uses the
keyring store, those credentials already live in the shared store.
Either way, `omaseal run` covers the *other* keys Codex MCP servers and
shell tools need.

## Unlock on demand and client timeouts

When an agent asks for a secret while OmaSeal is locked, the MCP server shows
one passphrase prompt on the owner's screen and the waiting call resumes after
unlock. The prompt runs for up to 120 s. No prompt is shown without a
graphical session, over SSH, or while the screen is locked (the call returns
`unlock_unavailable` at once). The lock watcher (`contrib/omaseal-lock-watch`)
supplies the screen-locked signal.

How long a call waits depends on the client, identified from the MCP
`initialize` `clientInfo.name`:

| Client | Tool timeout | Behaviour |
| --- | --- | --- |
| Claude Code, OpenCode | hours | waits the full 120 s |
| Codex, Cursor | about 60 s | gets `unlock_pending` at 50 s; the prompt stays open, retry the call to rejoin it |
| unknown | assumed short | same as Codex and Cursor |

`unlock_pending` is not a final answer. Retry and the call joins the open
prompt.

Codex users who want the full wait set both of these together, in the Codex
config and the `omaseal` MCP server environment:

```toml
tool_timeout_sec = 150
# env for the omaseal MCP server
OMASEAL_MCP_WAIT_SECONDS = 120
```

`OMASEAL_MCP_WAIT_SECONDS` overrides the wait for every client.

## Inject-only agents

By default agents may read a secret's value through the MCP tools
`omaseal_get` and `omaseal_resolve` (`agent_reads: direct`). To keep values out
of agent context entirely, switch to inject-only:

```bash
omaseal agent reads inject   # tightens; no confirmation needed
omaseal agent reads direct   # loosens; asks for fingerprint or a desktop dialog
omaseal agent reads          # show the current value
```

Under `inject`, `omaseal_get` and `omaseal_resolve` return the code
`use_inject` before touching the store or showing an unlock prompt, and agents
use `omaseal_run` (a command argv plus an env map of `NAME` to
`service/account`) so the secret is set as an environment variable for that
one command. `omaseal agent status --json` and `omaseal_status` report
`agent_reads`. Switching back to `direct` never honors `allow_ungated`.

The policy binds the MCP server only. `omaseal get` in your own terminal is
unaffected. An agent with shell access can still run the CLI, so add a second
layer in the client.

Claude Code, in `settings.json`:

```json
{
  "permissions": {
    "deny": [
      "Bash(omaseal get:*)",
      "Bash(omaseal reveal:*)",
      "Bash(omaseal getver:*)",
      "Bash(omaseal resolve:*)",
      "mcp__omaseal__omaseal_get",
      "mcp__omaseal__omaseal_resolve"
    ]
  }
}
```

The MCP tool names are `mcp__<server>__omaseal_get` and
`mcp__<server>__omaseal_resolve`; replace `omaseal` with the server name in
your config.

Codex, in `~/.codex/config.toml`, disable the two read tools on the server
entry (the `[mcp_servers."omaseal"]` table that already holds your per-tool
`approval_mode` sections):

```toml
[mcp_servers."omaseal"]
command = "omaseal"
args = ["mcp"]
disabled_tools = ["omaseal_get", "omaseal_resolve"]
```

Deny rules in the client stop the call before OmaSeal sees it; the engine
policy covers clients that have no such rules. Use both.

## What `omaseal run` is not

- It does not weaken the manifest/presence boundary — those govern the
  **agent channels** (MCP/IPC/`agent unlock`). The exec'd server process is
  a local process with user-level access; the Secret Service session
  itself already trusts it (same as `env` blocks today). `run` just
  removes the copy-paste plaintext middle step.
- It is not a prompt surface. If a secret is missing it exits instead of
  asking — agents can't block on it, and can't be prompt-injected into
  approving anything through it.
- For cloud harnesses (Devin cloud agents, Cursor background VMs) the local
  keyring isn't reachable — use each platform's native secrets UI there.
