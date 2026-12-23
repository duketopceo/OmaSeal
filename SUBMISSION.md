### Repository URL

https://github.com/duketopceo/OmaSeal

### Category

System

### Tags

security, bar, quickshell

### Suggest a missing tag

_No response_

### Maintainer notes

OmaSeal is a first-party Omarchy keyring that gives the desktop a macOS Keychain-style secret store. It uses the existing `gnome-keyring` / Secret Service stack and adds an Omarchy-native CLI, Quickshell panel, `omarchy-shell` JSON IPC, and MCP server so any plugin or agent can store and request secrets without inventing its own storage.

Key features:
- `get / set / delete / list` over `gnome-keyring`.
- `resolve` with automatic fallback to 1Password (`op`) and Bitwarden (`bw`), caching locally.
- `reveal` behind a fail-closed user-presence gate (`fprintd`, else a GUI
  confirm via pinentry/zenity; denies when no mechanism exists).
- Quickshell bar widget and panel for browse/add/copy/delete.
- MCP stdio server for agents: `omaseal_get`, `omaseal_resolve`, `omaseal_set`, `omaseal_delete`, `omaseal_list`.
- JSON IPC surface for other Quickshell/Omarchy plugins.
- Agent access modes (`open`, `ask`, `lock`) with presence-gated unlock;
  ungated `ask` is a separate deliberate opt-out (`--ungated`).
- Local `manifest audit`/`apply` lint + human-gated policy changes, with an optional Jev decision layer (opt-in — see privacy).

Installation:

```sh
yay -S omaseal-bin
```

Removal:

```sh
# packaged (AUR) install:
sudo pacman -R omaseal-bin
# install.sh install:
omarchy plugin disable io.github.duketopceo.omaseal
omarchy plugin remove io.github.duketopceo.omaseal
rm -f ~/.local/bin/omaseal
```

Permissions / dependencies:
- Requires `gnome-keyring-daemon` (Secret Service provider). Already on Omarchy.
- Optional 1Password CLI (`op`) or Bitwarden CLI (`bw`) for import/resolve.
- Optional `fprintd` for fingerprint confirmation; pinentry or zenity provide
  the GUI-confirm fallback. Without either, gated paths deny by default.
- Uses `wl-copy` for the panel's copy-to-clipboard action.

Privacy / consent:
- Secrets are stored only in the local Secret Service collection; no cloud or network is used by the core keyring.
- 1Password/Bitwarden calls are local CLI invocations; the bridge caches the secret in `gnome-keyring` after the first resolution.
- `list` returns metadata only; secret values are never printed by default.
- `omaseal manifest audit` lints the agent-access manifest fully locally.
- `omaseal test` is the engine's only outbound-network feature, and only on explicit invocation: a labeled API key is read in-process and sent once to its provider's pinned check endpoint; only the verdict (valid / invalid / could-not-test) is stored or printed. The destination hostname is TLS-visible (SNI). Ambient `HTTP_PROXY`/`HTTPS_PROXY` are ignored; `OMASEAL_PROXY` is the explicit opt-in.
- Optional Jev decision layer (off by default, `omaseal jev enable` to opt in): a local companion script may send keyring *metadata* — service/account names, access counts, manifest rules, never secret values — to OpenRouter. While disabled, nothing Jev-related runs or uses the network.

License: MIT

### Submission checklist

- [x] The repository is public and contains installation and removal instructions.
- [x] I have documented the plugin license and any external dependencies.
- [x] I confirm that I own or have permission to submit this plugin and its preview assets.
- [x] The plugin does not overwrite user configuration without explicit consent.
- [x] I understand that approval is for listing and is not a security review.
