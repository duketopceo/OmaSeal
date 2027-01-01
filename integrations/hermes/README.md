# OmaSeal Hermes plugin

Native Hermes secret source that resolves
configured environment variables from OmaSeal. Hermes loads it as a user plugin;
secrets arrive through Hermes' normal `secrets:` pipeline and are applied exactly
like any other source.

This is a **read-only** integration. It never calls `omaseal set`, `delete`, or
any mutating tool.

## Install

OmaSeal's embedded feature is the default path. It needs an existing
`${HERMES_HOME:-$HOME/.hermes}` with `config.yaml`, then installs the plugin and
updates only the managed keys in that file. Unrelated YAML and comments stay
intact; a second run is idempotent and merges new mappings.

```sh
omaseal features enable hermes \
  --env OPENROUTER_API_KEY=openrouter/default \
  --env KURULTAI_TOKEN=omaseal://kurultai/personal-claude-agent-token
omaseal features status hermes
```

It works on Linux and macOS. Run it from a terminal to enter mappings
interactively, or pass repeatable `--env NAME=service/account` flags. Existing
mappings are preserved; pass `--env` for the same name to replace one. Setup
verifies the written config statically without starting Hermes or reading
secrets. Restart Hermes after enabling.

`omaseal features disable hermes` removes `omaseal` from `plugins.enabled` and
removes the whole `secrets.omaseal` block, including settings you added by
hand. Before editing, it saves `config.yaml` beside itself as
`config.yaml.omaseal-bak-<time>`, with the same permissions, and prints the
path. It acts only on the current `HERMES_HOME` and names any other home still
configured. Enable refuses a config with duplicate managed keys or a YAML
merge key (`<<`) where it would write. It deletes embedded plugin files only when
OmaSeal installed them and they are unchanged. A user-edited copy or symlink is
left in place.

### Manual install (fallback)

```sh
./install.sh
```

`install.sh` symlinks this directory into `${HERMES_HOME:-$HOME/.hermes}/plugins/omaseal`.
It refuses to overwrite a non-symlink at that path. Restart Hermes after
enabling. If `~/.hermes/plugins/omaseal` is already a symlink, the native
feature leaves it untouched and edits only YAML.

## Configure

In `$HERMES_HOME/config.yaml`:

```yaml
plugins:
  enabled:
    - omaseal

secrets:
  omaseal:
    enabled: true
    # Optional: defaults to `omaseal` on PATH.
    # binary_path: /Users/you/.local/bin/omaseal
    # timeout_seconds: 15
    # override_existing: true
    env:
      OPENROUTER_API_KEY: "openrouter/default"
      KURULTAI_TOKEN: "omaseal://kurultai/personal-claude-agent-token"
```

`env` maps Hermes environment variable names to OmaSeal refs:
`service/account`, `omaseal://service/account`, or `kurultai/...` style refs
with slashes in the account. Invalid names or refs are skipped with a warning.
If no valid entries remain, the source reports `NOT_CONFIGURED`.

## Security model

- Reads go through `omaseal mcp serve` over stdio only. The plugin never shells
  out to `omaseal get`, so every read passes through OmaSeal's agent gate:
  agent mode, the session lock, and the AI manifest at
  `~/.config/omaseal/ai-manifest.txt`.
- The plugin cannot unlock the store or arm the agent. Those require a terminal
  or GUI prompt. Run `omaseal agent unlock` yourself, then re-run Hermes.
- The child process gets a minimal allowlisted environment plus
  `OMASEAL_GUI_PROMPT=off` and `NO_COLOR=1`. Parent credentials such as
  `OPENAI_API_KEY` or `HERMES_HOME` are not passed through. The XDG variables
  that locate OmaSeal's config, state, and runtime dirs are passed through.
- Fail closed: any refused or missing ref fails the whole source and applies
  nothing. Partial secret sets are never applied.
- Secret values are never logged, echoed in warnings, or written to disk. The
  plugin keeps no cache; values live only in the `FetchResult`.
- Child output that is not valid JSON-RPC is discarded, never echoed into an
  error message. A timeout kills the child process.
- Warnings are fixed notices. OmaSeal's rotation block embeds operator free
  text (who flagged it and why), which could contain the value, so the plugin
  forwards only "flagged for rotation" with the ref name.

## Behavior

1. Validate config and collect unique refs.
2. Spawn `omaseal mcp serve` with `OMASEAL_GUI_PROMPT=off`.
3. Send `initialize`, `notifications/initialized`, then one `tools/call` for
   `omaseal_get` per unique ref, batched, and read JSON lines until the
   response for the last id arrives.
4. First text block of a successful result is the value. Later blocks are
   warnings. `isError` text is parsed for `(code: ...)` and mapped to a Hermes
   `ErrorKind` with a specific remediation string.

| OmaSeal code | Hermes `ErrorKind` |
|---|---|
| `agent_locked`, `agent_unauthorized`, `agent_policy_read`, `manifest_denied`, `manifest_error`, `locked`, `unlock_denied`, `unlock_pending`, `unlock_timeout`, `no_gui_session`, `no_gui_prompter`, `prompt_cancelled`, `prompt_failed`, `keyring_unavailable`, `session_unreachable` | `AUTH_FAILED` |
| `store_uninitialized` | `NOT_CONFIGURED` |
| `keyring_timeout` | `TIMEOUT` |
| `not_found`, `empty_value` | `EMPTY_VALUE` |
| `invalid_name`, `invalid_sort` | `REF_INVALID` |
| anything else (including `tamper`, `rate_limited`) | `INTERNAL` |

## Tests

```sh
cd integrations/hermes
PYTHONPATH="$HOME/.hermes/hermes-agent" \
  "$HOME/.hermes/hermes-agent/venv/bin/python" -m unittest discover -s tests -v
```

The suite uses a fake `omaseal` executable that speaks the same JSON-RPC
protocol and covers: contract attributes, ref parsing, missing binary, invalid
config, happy path, deduplicated rotation warnings, child env allowlist,
agent-locked, store-locked, manifest-denied, one bad ref failing all, empty
value, timeout, non-JSON output, crash status, remediation strings, and an
integration pass through Hermes' real `PluginManager` and registry.

## Known limits

- v1 has no `hermes secrets omaseal` CLI subcommand (for example, an interactive
  unlock wrapper). Unlock in a terminal for now.
- Success responses are verified against a protocol-identical harness. The live
  binary was exercised for handshake and error paths with the store locked (
  `code: locked`), which is why `locked` and other store codes are mapped.
- If OmaSeal adds error codes or changes result shapes, update
  `omaseal_source.py` and its tests before upgrading. A code that falls through
  maps to `INTERNAL` and fails closed.
- A later Blood rewrite, if any, stays on its own branch behind the same
  `omaseal mcp serve` contract. This plugin is Python and does not depend on
  Blood.
