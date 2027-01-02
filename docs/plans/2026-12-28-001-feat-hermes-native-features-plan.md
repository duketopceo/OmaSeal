---
title: Native Feature Setup for Hermes and Tailscale Sync - Plan
type: feat
date: 2026-12-28
artifact_contract: ce-unified-plan/v1
artifact_readiness: implementation-ready
product_contract_source: ce-plan-bootstrap
execution: code
---

# Native Feature Setup for Hermes and Tailscale Sync - Plan

## Goal Capsule

- **Objective:** Make OmaSeal onboarding expose optional capabilities as first-class features: `omaseal features list|status|enable|disable`, starting with the Hermes secret source and one-way Tailscale device sync.
- **Authority:** This plan governs the feature surface, safe file ownership, setup and doctor integration, and the two initial features. Existing native-store, recipient, replica, and Hermes plugin security contracts remain authoritative.
- **Stop conditions:** Never read, print, log, or store secret values during setup or verification. Never copy identity files or recipients during sync. Never weaken presence-gated recipient changes. Never overwrite unrelated Hermes YAML or user-owned files. Never add two-way sync or shared identities.
- **Execution profile:** `code`. Two feature implementations on one shared CLI surface, with tests and docs in the same branch.

---

## Product Contract

### Summary

A new user can discover optional integrations from one place instead of assembling scripts and YAML by hand. `omaseal features` shows what exists, whether it is configured, and one command to change it. The first catalog contains only `hermes` and `tailscale-sync`. Hermes setup installs the existing plugin, enables it in the user's Hermes config, and records their own `ENV_VAR -> OmaSeal ref` mappings. Tailscale setup configures a primary writer and read-only replicas, pairs replicas over Tailscale SSH, and installs the sync trigger. Both features surface in `setup` and `doctor`, support JSON output, and disable cleanly.

### Problem Frame

PR #128 shipped the Hermes plugin, but installation still requires a shell script, manual YAML edits, and hand-written environment mappings. PR #129 added self-update, but feature setup is still repository-shaped. Tailscale sync has working scripts and tests, but setup requires copying binaries and unit files, editing environment files, and running systemctl or launchctl manually. New users see disconnected commands rather than capabilities.

### Requirements

**Feature surface**

- R1. `omaseal features` lists the catalog; `features list`, `features status [name]`, `features enable <name>`, and `features disable <name>` are the supported verbs. `--json` returns structured output. Help names the available features and flags.
- R2. `omaseal setup` surfaces feature state and next commands. `omaseal doctor` adds one optional feature-health check without failing the required checks.
- R3. Status never reads secret values. It reports configuration, managed-file, and service state from config/plugin/YAML metadata only.
- R4. Unknown feature names, invalid flags, and unsupported platforms fail with a clear message and exit 1.

**Hermes secret source**

- R5. `features enable hermes` detects `$HERMES_HOME` or `~/.hermes`, requires an existing Hermes home/config, installs the embedded plugin under `plugins/omaseal`, and enables it in `plugins.enabled`.
- R6. The user supplies mappings through repeatable `--env NAME=service/account` flags or an interactive prompt. Existing mappings are loaded and preserved. At least one valid mapping is required. Names are valid environment identifiers; refs contain no whitespace or control characters.
- R7. Hermes YAML editing is surgical: unrelated settings and comments stay intact. The feature manages `plugins.enabled` membership and the `secrets.omaseal` block only. Ambiguous inline mappings are rejected rather than rewritten destructively.
- R8. Enable writes `secrets.omaseal.enabled: true`, `override_existing: true` on newly created blocks, and the merged `env` mappings. Re-running enable is idempotent, updates managed plugin files, and merges new mappings.
- R9. Disable removes `omaseal` from `plugins.enabled` and removes `secrets.omaseal`, leaving all other YAML untouched. It removes plugin files only when OmaSeal installed and still owns them; a symlink or edited user copy is left in place with a notice.
- R10. Status reports missing Hermes, missing plugin files, disabled plugin/config, outdated managed files, empty mappings, and a missing `omaseal` binary as distinct checks. Enable verifies the resulting config and plugin statically without invoking Hermes or reading secrets.

**Tailscale device sync**

- R11. `features enable tailscale-sync --role primary|replica` configures the machine's role. Interactive use prompts for the role when omitted; non-interactive use requires the flag. Primary is supported on Linux only because the canonical sync script uses bash 4 features; replicas work on Linux and macOS. Unsupported role/platform combinations fail before changing files.
- R12. Replica setup enables native read-only replica mode, records the feature role, creates the identity when run on a TTY, and prints the public recipient key. It never configures sync triggers or accepts primary hosts.
- R13. Primary setup requires a writable native store and one or more replica SSH hosts. Hosts come from repeatable/comma-separated `--hosts` or interactive selection. When `tailscale` is available, `tailscale status --json` supplies online peer names; selection by number or hostname is supported. Confirmation remains explicit; peer discovery never auto-enrolls a machine.
- R14. Before changing recipients, primary preflights every host over `ssh -o BatchMode=yes`: the remote must answer `omaseal recipients list --json` and identify itself as a read-only replica. All public keys are validated before any presence-gated registration starts.
- R15. Registration uses the existing `addStoreRecipient` path for each new replica. Existing matching recipients are skipped idempotently; conflicting names or keys fail without silent replacement. Partial failures report which hosts were already registered.
- R16. Linux primary setup installs the embedded `omaseal-sync` script and systemd user units. The trigger passes configured hosts and the local encrypted `store.json` path. Only `store.json` is copied; identities, recipient snapshots, locks, and session files never move.
- R17. `features status tailscale-sync` reports role, paired hosts, script/trigger presence, service health where observable, Tailscale/SSH/Python availability, and degraded reasons. It never contains a secret value.
- R18. `features disable tailscale-sync` stops and removes managed triggers, clears feature config, and restores the prior replica flag. It does not remove already registered recipients because that requires a separate presence-gated re-encryption; output names the retained recipients and the command to remove them.

### Acceptance Examples

- A1. A Hermes user with unrelated YAML and a commented `plugins.enabled` list enables Hermes with one mapping. Only the plugin list, `secrets.omaseal`, and managed plugin directory change. A second enable makes no duplicate entries. Disable removes only those additions.
- A2. A user with a developer symlink at `~/.hermes/plugins/omaseal` enables Hermes. OmaSeal edits YAML and reports the plugin as externally managed; disable never removes the symlink.
- A3. On a replica machine, the user runs `omaseal features enable tailscale-sync --role replica`. The machine becomes read-only, prints an `age1...` public key, and status reports replica-ready.
- A4. On a Linux primary, the user selects one discovered online peer. OmaSeal verifies the peer is a read-only replica, asks for presence once, registers it, writes the host config, installs systemd user units, and reports one-way sync enabled.
- A5. A host that is writable, unreachable, missing the CLI, or not a replica fails preflight. No recipient registration or service file is written for that attempt.

### Scope Boundaries

- Only `hermes` and `tailscale-sync` enter the catalog.
- No native replacement for the battle-tested sync transport; the embedded script remains the transport.
- No Windows support. Linux is the service-managed primary platform; macOS supports replica mode only. A macOS primary fails before changes because the canonical script uses bash 4 `mapfile` and associative arrays.
- No automatic recipient removal, two-way merging, identity sharing, or automatic secret-ref creation.
- No plugin runtime changes beyond keeping embedded assets byte-identical to `integrations/hermes`.

---

## Planning Contract

### Key Technical Decisions

- KTD1. **Wrap the sync script, do not rewrite transport.** `contrib/sync/omaseal-sync` already enforces atomic remote replacement, hash verification, recipient stanza floors, and file exclusions. Embed it into the Go binary and keep `contrib/sync` as the readable source. A parity test fails if the embedded copy drifts.
- KTD2. **Embed the Hermes plugin.** Installed binaries have no repo checkout. Copy the plugin package under `engine/assets/hermes`, embed it, and add a parity test against `integrations/hermes`. Refuse to overwrite a non-managed directory; use a state file with file hashes to prove ownership and detect local edits.
- KTD3. **Edit YAML by structure-aware lines.** Avoid a YAML marshal that erases comments. Find top-level and child blocks by indentation, edit only the named keys, preserve original file mode via atomic write, and reject unsupported inline `env` maps with guidance. Keep the parser small and table-tested.
- KTD4. **Store feature intent in typed config.** Add `tailscale_sync: {role, hosts}` to `omasealConfig`. Hermes state derives from Hermes config plus plugin files. Managed-file hashes live under `$XDG_STATE_HOME/omaseal/features/<name>.json`, separate from user intent.
- KTD5. **Generate systemd units from templates.** Linux user units are rendered from the resolved script, store, and config paths. Command execution sits behind a small runner seam so tests verify rendered files without touching the host service manager. macOS primary setup is refused rather than forking the bash transport.
- KTD6. **Reuse pairing and gate primitives.** Replica public keys come from existing recipient listing output. Register through `addStoreRecipient`, preserving strict presence and audit logging. Preflight all hosts and call the presence gate once per new host.
- KTD7. **Disable is ownership-aware.** Only delete a file when its current SHA-256 matches the hash OmaSeal recorded at install/enable time. Stop services before deleting units. Leave recipient encryption state untouched and explain the retained registrations.
- KTD8. **Fast list, detailed status.** List/status without network or service probes uses local metadata only; detailed status may probe systemd when available. Setup uses the fast view. Doctor uses one optional aggregate check.

### Assumptions

- Hermes config uses block-style YAML for `plugins.enabled` and `secrets.omaseal.env`; inline lists are handled for `plugins.enabled`, while inline `env` maps produce an actionable error.
- A Linux primary can reach replicas with non-interactive Tailscale SSH and the remote `omaseal` binary on PATH. Replica setup is completed interactively first.
- `python3` is available on primary machines because the existing sync script uses it for stanza counting.
- Setup does not auto-create secrets or guess which environment variables a user needs.

### Sequencing

1. Build the feature registry, CLI dispatch, status JSON, setup/doctor hooks, ownership state, and Hermes implementation.
2. Add Tailscale replica/primary configuration, discovery, pairing, service installation, status, and disable on the same registry.
3. Add parity, command-surface, docs, and end-to-end fixture tests; raise the CLI surface cap only for the new visible group.

---

## Implementation Units

### U1. Feature surface, ownership state, and Hermes setup

- **Goal:** Add `omaseal features` with Hermes fully working and a registry ready for Tailscale.
- **Files:** `engine/features.go`, `engine/featurestate.go`, `engine/hermesfeature.go`, `engine/hermesyaml.go`, `engine/assets/hermes/*`, tests; `engine/config.go`, `engine/main.go`, `engine/cli.go`, `engine/setup.go`, `engine/doctor.go`, `engine/cli_test.go`.
- **Patterns:** Follow Cobra `cliSpecs` groups and legacy dispatch. Reuse `readConfigPreservingMode`, `writeFileMode`, `setupReader`, `ui.Confirm`, `requirePresenceStrict` conventions, and doctor's optional checks.
- **Tests:** YAML editor table tests for absent/existing/comment/inline-list/idempotent/merge/reject cases; plugin install/update/external/disable ownership tests; mapping validation; feature list/status JSON without secret reads; config mode preservation; setup/doctor smoke tests.
- **Verification:** `go -C engine test . -run 'Test.*(Feature|HermesYAML|HermesFeature)'` and temporary-HOME CLI enable/status/disable fixture.

### U2. Tailscale sync feature

- **Goal:** Add replica and primary setup, peer discovery, preflight pairing, trigger installation, status, and disable.
- **Files:** `engine/tailscalefeature.go`, `engine/syncservice.go`, `engine/assets/sync/omaseal-sync`, tests; `engine/features.go`, `engine/config.go`.
- **Patterns:** Keep transport in the embedded script. Use `exec.CommandContext` with timeouts. Validate every host before passing to SSH/SCP arguments. Use `age.ParseX25519Recipient` for remote keys. Generate systemd units as pure functions.
- **Tests:** role/flag parsing; Tailscale status JSON parsing and numbered selection; host validation/deduplication; remote recipient JSON parsing and rejection of writable hosts; preflight-before-add ordering and idempotent pairing with injected fetch/add functions; systemd unit golden files; ownership-aware disable and replica-flag restoration; asset parity.
- **Verification:** `go -C engine test . -run 'Test.*(Tailscale|SyncService)'`.

### U3. Documentation and cross-surface checks

- **Goal:** Make the native path the documented default and keep manual scripts as advanced fallback.
- **Files:** `README.md`, `contrib/sync/README.md`, `integrations/hermes/README.md`, `CONCEPTS.md`, tests in `engine/features_test.go`.
- **Tests:** CLI surface cap updated for one new visible top-level group; help lists verbs and feature names; JSON contracts stable; docs commands match actual flags.
- **Verification:** Full Go tests, Python Hermes plugin tests, `go -C engine vet ./...`, `(cd engine && staticcheck ./...)` when installed, and a manual temp-HOME CLI walkthrough.

---

## Verification Contract

| Check | Command | Covers | Done signal |
|---|---|---|---|
| Focused Go tests | `go -C engine test . -run 'Test.*(Feature\|Hermes\|Tailscale\|SyncService)'` | U1, U2, U3 | Pass |
| Hermes plugin tests | `cd integrations/hermes && PYTHONPATH=tests/stub python3 -B -m unittest discover -s tests -v` | Embedded source parity, plugin behavior | Pass; the two real-runtime tests are skipped |
| Full Go tests | `go -C engine test ./...` | Regression surface | Pass except documented pre-existing macOS DBus/keyring failures |
| Static checks | `go -C engine vet ./...` and `(cd engine && staticcheck ./...)` | Go correctness | Clean; staticcheck unavailable is recorded |
| CLI fixture | Build to temp, run with isolated `HOME`/XDG and fake Hermes config | R1-R10 | Enable/list/status/disable work, YAML preserves unrelated bytes, no real host config touched |
| Help and JSON | `omaseal features --help`, `omaseal features --json` | R1, R4 | Stable fields, exit 1 on unknown names |

---

## Definition of Done

- All requirements R1-R18 and acceptance examples A1-A5 are implemented and covered by tests.
- No secret value is read, emitted, logged, or serialized by any feature command.
- Hermes enable/disable is idempotent and preserves unrelated YAML and external plugin installs.
- Tailscale pairing preflights every replica, uses presence-gated registration, installs a one-way trigger, and disables without touching recipient history.
- Embedded assets match their canonical repository sources.
- Docs describe the native commands and retain the manual sync path as fallback.
- Go tests, plugin tests, vet, build, and temporary-HOME CLI checks pass; remaining pre-existing platform-only failures are recorded.
