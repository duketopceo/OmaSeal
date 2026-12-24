---
title: API-Key Item Labels and Health Testing - Plan
type: feat
date: 2026-12-22
artifact_contract: ce-unified-plan/v1
artifact_readiness: implementation-ready
product_contract_source: ce-plan-bootstrap
execution: code
deepened: 2026-12-22
---

# API-Key Item Labels and Health Testing - Plan

## Goal Capsule

- **Objective:** Label vault items as API keys with a `provider` identity, and add `omaseal test` — a verdict-only health check that validates the stored key against its provider's endpoint inside the engine, exposed on CLI, IPC, MCP, and the secrets panel (issue duketopceo/OmaSeal#110).
- **Authority:** Issue #110's product decisions govern WHAT; this plan's KTDs govern HOW (including two evidence-backed corrections to the issue's storage assumptions); repo conventions (AGENTS.md, DESIGN.md, flags.json precedent) govern style.
- **Stop conditions:** secret material or provider response bodies reaching any output, log, or serialized result; arbitrary-URL validation; auto-rotation/auto-flag behavior; endpoints outside the pinned registry.
- **Execution profile:** `code`. Units land as atomic commits in dependency order.

---

## Product Contract

### Summary

Label vault items `type=api-key` with a `provider` attr, add `omaseal test <service> <account>` and `omaseal test --all` that validate keys against a small built-in provider registry in-process, and surface verdict-only results across `ls`, IPC, MCP, and the panel. The plan covers engine, CLI, agent surfaces, and panel UX; `#`-alias input is a conditional hook on open issue #109, not a dependency. Out of scope per the issue: user-supplied validators, arbitrary-URL checks, auto-rotation/unflag.

### Problem Frame

The vault holds ~1000 secrets, many of them API keys, with no way to know whether a key still works without `omaseal get`-ing it into a shell or agent context and curling the provider — the secret crosses a trust boundary just to be validated. Several items already carry `[ROTATE]` flags set on vibes; an evidence-based verdict makes those flags actionable and lets agents check key health without ever receiving key material.

### Requirements

**Labeling**

- R1. Items can be labeled `type=api-key` with a `provider` attr from the CLI, on `set` and post-hoc on existing items; providers needing auxiliary auth data declare documented attrs (`cf_email`, `cf_auth`) stored alongside the label.
- R2. `ls` plain output, `ls --json`, IPC `list`, and MCP `omaseal_list` surface the label and provider; the panel row shows them.

**Test engine**

- R3. `omaseal test <service> <account>` reads the secret in-process, validates it against the provider's endpoint, and returns verdict + provider + timestamp only — never prints, logs, serializes, or returns key material or provider response bodies. `valid` means "authenticates at the pinned endpoint" — scopes and permissions are not verified; this wording carries into `mcpInstructions` and panel tooltip text.
- R4. Exit codes: `0` valid, `1` invalid/expired, `2` could-not-test (network, rate-limit, provider 5xx, no validator) — distinct from invalid so a flaky endpoint cannot mass-flag good keys.
- R5. Validators key off the `provider` attr, never free-text URLs; unknown or missing provider yields could-not-test (`provider_unsupported`), never a guessed endpoint.
- R6. The registry covers `openrouter`, `groq`, `github`, `cloudflare` (both API-token and global-key auth forms).
- R7. Test honors store lock state end-to-end: locked store returns `code=locked`; over SSH or a missing runtime dir it returns `session_unreachable`; it never fires a GUI prompt in agent-spawned contexts.
- R8. The internal secret read writes an `access` audit line tagged so verification is distinguishable from disclosure in `omaseal stats`.

**Bulk**

- R9. `omaseal test --all [--provider <p>] [--json] [--limit <n>]` iterates labeled testable items with bounded concurrency, paces calls per provider and honors provider 429s with backoff, persists per-item results as they complete, and reports completed/total/interrupted.
- R10. `[ROTATE]`-flagged items are tested — a still-valid flagged key is useful information.
- R11. Manifest-DENY items are refused individually and excluded from bulk enumeration entirely.

**Surfaces**

- R12. Per-item results cache in metadata (`last_test_at`, `last_test_verdict`, `last_test_provider`, plus reason class and provider-reported expiry when known) and surface through the shared list enrichment so `ls`, IPC `list`, `omaseal_list`, and the panel all show staleness.
- R13. IPC gains a `test` verb; the panel gains a per-row Test action, a Test-all action with live progress, and inline verdict badges.
- R14. MCP gains `omaseal_test` and `omaseal_test_all` returning a structured verdict shape (`verdict`, `provider`, `reason_class`, `retry_after_ms`, `tested_at`, `cached`) that lets an agent decide rotate-vs-retry without parsing prose; bulk additionally requires an unlocked session — one verdict's existence side-channel is not a thousand's.
- R15. `test` accepts `#`-alias input when the #109 alias resolution exists; the hook is conditional — #109 is open and not a dependency of this plan.

### Scope Boundaries

- No arbitrary-URL validation (SSRF surface + keys leaking to typo'd hosts).
- No user-supplied validator attrs — that is the issue's explicitly deferred phase 2.
- No auto-rotation, no auto-unflag, no auto-flag-on-invalid — results inform, humans decide.
- No MCP progress notifications or streaming to agents — bulk results persist per-item and are read back via `omaseal_list`.
- No scheduled or cron health-check loop.
- No retries/backoff orchestration beyond per-item timeout + provider pacing — retry policy is the caller's job, informed by `reason_class`/`retry_after_ms`.

#### Deferred to Follow-Up Work

- Replica propagation of labels and verdicts: index/sidecar metadata does not sync today (only `store.json` travels); widening sync scope is a separate sync follow-up.
- Auto-flagging items whose test returns `invalid` via `FlagRotation` — the API exists; needs a product decision since the issue reserves flagging for humans.
- Mirroring the `type` label onto the D-Bus `Type` property during index reconcile for Secret Service consumers.
- Per-item `retry-after` scheduling hints beyond the passive `retry_after_ms` field.
- Encrypting the label/verdict sidecars — today they are a same-UID-readable metadata inventory (accepted risk, see Risks & Dependencies).

### Sources

- Origin: [duketopceo/OmaSeal#110](https://github.com/duketopceo/OmaSeal/issues/110) — problem frame, proposal, non-goals, seams, testing expectations.
- Related: [duketopceo/OmaSeal#109](https://github.com/duketopceo/OmaSeal/issues/109) — `#`-alias resolution (open; conditional hook only).

---

## Planning Contract

### Key Technical Decisions

- KTD1. **Labels and verdicts live in statKey-keyed sidecars, not `items.json`.** (session-settled: user-approved — chosen over the issue's index-fields proposal: `items.json` is daemon-owned, saved under `d.mu` with no flock, and races CLI writes; it also does not sync, so the issue's "syncs like the rest of the index" premise does not hold.) Two files beside `flags.json` in the state dir — `labels.json` (`{type, provider}` per `statKey(service,account)`) and `tests.json` (`{verdict, reason_class, provider, tested_at, key_expiry}`) — each using the proven `updateFlags` flock'd load-modify-save discipline (`engine/flags.go:79-104`). This works on every backend, on read-only replicas (for reads), and without the daemon running. `svcItem.ItemType` remains the D-Bus-only surface; mirroring labels into it is deferred.

- KTD2. **This feature introduces the engine's first outbound HTTP — with a hardened client posture.** The binary has no `net/http` today, and the Jev plan treated egress as a marketplace-disclosure event. The registry is a pinned built-in map of provider → `{endpoint, method, auth style, key-prefix allowlist, verdict predicate}` behind a package-var client seam for tests. Client posture: `Proxy: nil` (a hostile `HTTPS_PROXY` must not see Authorization headers — `ProxyFromEnvironment` is never used), `CheckRedirect` refuses every redirect (a same-host 3xx still forwards the bearer), no `InsecureSkipVerify` anywhere, timeouts mirroring `keyringOpTimeout`/`keyringPromptTimeout` discipline. Direct egress is a stated environmental requirement — behind a mandatory egress proxy every test returns `could_not_test`/`network_unreachable` by design; `OMASEAL_PROXY=<url>` is the explicit opt-in for those environments (the proxy then sees key-bearing requests, which the disclosure text states). `HTTPS_PROXY`/`ProxyFromEnvironment` never apply implicitly. `SUBMISSION.md` and README privacy text gain a disclosure paragraph covering provider contact and SNI visibility of which providers are checked.

- KTD3. **Only provider auth rejection means `invalid`; everything else is `could-not-test`.** Verified endpoint contract per provider:

  | provider | check | valid | invalid | could-not-test |
  |---|---|---|---|---|
  | openrouter | `GET /api/v1/key` Bearer (canonical; legacy `/api/v1/auth/key` also works) | 200 | 401 | 429 / 5xx / timeout |
  | groq | `GET /openai/v1/models` Bearer | 200 | 401 with `error.code=invalid_api_key` | 429 / 403 geo-block / 5xx |
  | github | `GET /rate_limit` Bearer (free; falls back to `/user`) | 200 | 401 `Bad credentials` | 403/429 with `x-ratelimit-remaining: 0` or `retry-after` |
  | cloudflare token | `GET /client/v4/user/tokens/verify` Bearer | `success:true` + `result.status=active` | `success:false` auth error, or `status=disabled/expired` | 429 / 5xx |
  | cloudflare global key | `GET /client/v4/user` `X-Auth-Email`+`X-Auth-Key` | 200 | 4xx auth | 429 / 5xx |

  The Cloudflare auth form is routed by an explicit `cf_auth` label (`global` → `X-Auth-Email`/`X-Auth-Key`; `token` → Bearer verify) with `token` the documented default when the label is absent — real global API keys can be unprefixed hex, so value prefix alone never steers the auth form. The global-key auth email comes from the `cf_email` label, falling back to the item's `account` field (sanitized). Provider error text is truncated and sanitized before surfacing — error bodies can echo request headers including the key; `reason` strings are built from a fixed enum, never formatted with provider text, and `retry_after_ms` is capped so a hostile endpoint cannot write absurd retry hints into `tests.json`. Registry entries may declare a key-prefix allowlist (`ghp_`/`github_pat_`, `sk-or-`, `gsk_`, `cfk_`/`cfat_`/`cfut_`); a non-matching value returns `could_not_test`/`format_mismatch` **before** any egress — a mislabeled `provider` must not steer a live key into another provider's auth-failure logs.

- KTD4. **Agent policy: DENY refuses everywhere; per-secret ASK waived for single test; bulk and IPC sit one tier stricter.** (session-settled: user-approved — chosen over parity with `get`'s ASK policy: the verdict carries no secret, and the store must already be unlocked to read the key, so per-secret ASK adds no gate the lock does not already impose.) Implemented as `checkManifestPolicyForTest` beside `checkManifestPolicy` (engine/mcp.go:289), not a manifest schema change — DENY still refuses because a verdict leaks key existence and validity. `omaseal_test_all` additionally requires an unlocked session: the ASK waiver is defensible for one verdict, not for a bulk validity sweep. IPC `test` adopts the same shape (lock + DENY honored, ASK waived) even though the channel is otherwise ungated — egress is a new capability class, not another read. Global mode `lock` refuses on all paths. Two consequences the policy alone doesn't cover: (a) the per-provider pacing clock lives inside the tester, shared by single and bulk paths, so a looped `omaseal_test` cannot outpace `omaseal_test_all` — looping is bounded by pacing, not prevented; (b) a per-item freshness TTL (default ~5 min on `last_test_at`) returns the persisted verdict with `cached: true` instead of re-egressing, and `EnrichItemsWithTestResults` suppresses `last_test_*` for ASK-policy items when no agent session is active — the waiver covers the live verdict, not permanent list-surface disclosure.

- KTD5. **Bulk test is a synchronous bounded run with per-item results persisted as they complete.** Concurrency ≈4 via the channel-semaphore pattern (`engine/keyring.go:346-372`), per-item network timeout, per-provider minimum-interval pacing plus 429 backoff (provider-side account flagging does not wait for a 429 — GitHub especially tracks abuse by account+IP), and an optional `--limit`. Persisted results make a client timeout harmless — the caller re-lists and sees everything completed so far; the response carries `completed`/`total`/`interrupted`. No async job table. Re-invocation resumes: items whose `last_test_at` is inside the freshness TTL are skipped (returned cached). Unlock-window renewal stays once per call — a paced run longer than the window locks mid-run, reports `interrupted`, and resumes cleanly on re-invocation; U3's `--help` text states the expected runtime bound versus the window.

- KTD6. **`test` reads via `storeGet`, never `Resolve`.** `Resolve` fans out to 1Password/Bitwarden CLIs and caches results locally — it would validate a cached value, not the stored one. Lock checks route through `lockedOrUnreachable`/`unauthorizedOrUnreachable` so SSH shells get `session_unreachable` rather than a misleading `locked` (see `docs/solutions/runtime-errors/store-locked-over-ssh-missing-runtime-dir.md`).

- KTD7. **The internal read logs an `access` line with a distinguishing tag.** Format: `access svc/acct caller=<cli|ipc|mcp> op=test` — `accessLogRe` (analytics.go:21) gains an optional ` op=<op>` capture between `caller=` and `chain=`. Without it the op tag is absorbed into the payload group: stats keys never match the item and `manifestDeniesPayload` cannot filter DENY items' test lines. With the capture, `omaseal stats` separates verification reads from disclosures. Verdict lines never carry the key or provider bodies; `WriteLog` format args never receive the secret.

- KTD8. **Labeling write path: `omaseal label <service> <account> [--type api-key] [--provider <p>]` plus `set --provider/--type` passthrough.** (session-settled: user-approved — chosen over assuming labels get set elsewhere: `omaseal set` accepts no attrs today and `items.json` is daemon-owned, so a new write path is required.) Both write `labels.json` through the same flock'd helper; `label` with no flags clears or prints current labels.

- KTD9. **Panel bulk progress comes from NDJSON on `omaseal test --all --json` stdout, not IPC.** The panel shells out to `omaseal` via `Process` (PanelJobs.qml) and does not use IPC; IPC stays one-shot request→response. With `--json`, the CLI emits one `{"type":"progress",...}` line per item before the final summary JSON — the panel parses lines as they arrive; other consumers ignore progress lines.

- KTD10. **Panel UX ships in this plan.** (session-settled: user-approved — chosen over deferring panel work to a follow-up: per-row Test, Test-all with progress, and verdict badges confirmed at scoping.)

### High-Level Technical Design

```mermaid
flowchart TB
  subgraph callers
    CLI["omaseal test / test --all"]
    MCP["omaseal_test / omaseal_test_all"]
    IPC["ipc test"]
    Panel["PanelJobs Process"]
  end

  subgraph engine
    Gate["lock + policy gates<br/>(lockedOrUnreachable,<br/>CheckAgentOperation, manifest DENY)"]
    Tester["tester.go<br/>registry + HTTP client + sanitize"]
    Store["storeGet (never Resolve)"]
    Sidecars["labels.json / tests.json<br/>flock'd RMW"]
    Enrich["EnrichItemsWithTestResults<br/>+ label enrichment"]
  end

  Providers["provider endpoints<br/>(pinned registry)"]
  Surfaces["ls / ipc list / omaseal_list / panel badges"]

  CLI --> Gate
  MCP --> Gate
  IPC --> Gate
  Panel -->|"spawns omaseal test --all --json"| CLI
  Gate --> Store --> Tester --> Providers
  Tester -->|"verdict only"| Sidecars
  Sidecars --> Enrich --> Surfaces
```

The secret flows `Store → Tester → Authorization header → provider` and nowhere else; every other arrow carries metadata only.

### System-Wide Impact

- **Agents are the primary surface, not a bolt-on.** Today an agent can only discover a dead key by `get`-ing it into context — `test` inverts that into verdict-without-disclosure, and `omaseal_test`/`omaseal_test_all` must ship in the same change as the CLI or the feature misses its purpose.
- **Verdicts are a new disclosure class.** A verdict leaks key *existence and validity* to callers who cannot read the secret — that is why DENY refuses everywhere, DENY rows are excluded from bulk enumeration, and `manifestDenies` filtering applies to `last_test_*` on every list surface.
- **First egress is a product-boundary change.** `omaseal` has claimed "no cloud dependency"; KTD2's disclosure text updates that claim honestly, and SNI visibility of contacted providers is part of what it discloses.
- **Audit surface grows.** Every test performs an internal `Get` — `op=test`-tagged `access` lines preserve forensics and keep `omaseal stats` honest (verification ≠ disclosure); bulk runs generate one access line per item, which is accepted log volume, not spam to suppress.
- **Human/agent parity is asymmetric by design.** The panel watches bulk progress live via NDJSON; agents get the same information by re-listing persisted `last_test_*` results — documented so it reads as intentional, not a gap.
- **`labels.json`/`tests.json` are same-UID-readable metadata inventories.** Consistent with the manifest's own "policy boundary, not confinement" posture — any same-UID process can already read the store.

### Risks & Dependencies

| Risk | Mitigation in plan |
|---|---|
| `set` + `test` composes into a hosted validity oracle for keys never stored by the user (an agent writes a candidate key, then tests it) | Documented as accepted risk — `set` is already agent-reachable; pinned registry bounds which providers the oracle covers |
| Bulk run flags the user's own provider account/IP even without 429s | Per-provider pacing + concurrency cap + `--limit` (KTD5); `omaseal_test_all` requires unlocked session (KTD4) |
| Mislabeled `provider` steers a live key into another provider's auth-failure logs | Key-prefix allowlist checked before egress → `format_mismatch` (KTD3) |
| Provider endpoint drift silently breaks or misclassifies verdicts | Registry is pinned and explicit; drift surfaces as `could_not_test`, never guessed endpoints (R5) |
| MCP client timeout on a long bulk run looks like failure | Per-item persistence; caller re-lists cached results; `interrupted` flag (KTD5) |
| `github-authentication-token-expiration` known bug (returns ~now for fine-grained PATs) | `key_expiry` sanity-checked against now before storing (U1) |
| Disclosure obligations unmet on first egress | `SUBMISSION.md`/README updates are part of U3, not an afterthought |

---

## Implementation Units

### U1. Provider validator registry and tester core

**Goal:** In-engine `TestSecret(service, account)` that reads the key and returns a structured verdict — the primitive every surface calls.

**Requirements:** R3, R4, R5, R6, R7; implements KTD2, KTD3, KTD6.

**Dependencies:** none.

**Files:**
- `engine/tester.go` — registry, HTTP client, verdict classification, `TestSecret`
- `engine/tester_test.go`

**Approach:**
1. Define `TestResult{Verdict, ReasonClass, Provider, RetryAfterMS, TestedAt, KeyExpiry, Flagged, Cached}` with `verdict ∈ valid|invalid|could_not_test` and `reason_class ∈ auth_rejected|disabled|expired|network_unreachable|rate_limited|provider_error|provider_unsupported|format_mismatch|item_missing|timeout`.
2. Registry: `provider → {endpoint, method, authHeader builder, key-prefix allowlist, classify(response)}` per KTD3's table, including the Cloudflare `cf_auth=global|token` label fork (auth email from the `cf_email` label, falling back to `account`, sanitized).
3. HTTP client per KTD2's posture: `Proxy: nil`, `CheckRedirect` refuses all redirects (any 3xx → `could_not_test`/`provider_error`), per-request timeout mirroring `keyringOpTimeout` discipline.
4. `TestSecret`: resolve `(service, account)` → `labels.json` lookup for `provider` (absent/unknown → `provider_unsupported`, no egress) → freshness check (`tests.json` verdict newer than the TTL → return it with `Cached: true`, no egress) → `storeGet` (not-found → `could_not_test`/`item_missing`) → key-prefix allowlist check (`format_mismatch`, no egress) → dispatch through the shared per-provider pacing clock → return verdict. Lock/read errors map to the existing `code=locked`/`session_unreachable` paths via `lockedOrUnreachable`/`unauthorizedOrUnreachable`.
5. Provider error bodies read at most a few hundred bytes, are never stored verbatim, and are sanitized before reaching `Reason`/log text; `reason` strings come from a fixed enum; provider `Retry-After` values are capped.
6. Write the `access svc/acct caller=... op=test` audit line (KTD7) — after policy checks pass, so refused attempts don't log fake access.

**Test scenarios:**
- Happy path: `httptest` server returning 200 for each of the four registry providers → `valid`.
- Auth rejection: 401 (openrouter/github), 401 + `invalid_api_key` body (groq), `success:false` + `status=disabled` (cloudflare) → `invalid` with the right `reason_class`.
- Could-not-test: 429 with `retry-after` → `rate_limited` + populated `RetryAfterMS`; 5xx → `provider_error`; connection refused/timeout → `network_unreachable`/`timeout`.
- No validator: item with no `provider` label, and with `provider=madeup` → `could_not_test`/`provider_unsupported`, zero outbound requests (assert no httptest hits).
- Prefix mismatch: GitHub-labeled item holding an `sk-or-…` value → `could_not_test`/`format_mismatch`, zero outbound requests.
- Cloudflare: `cf_auth=global` label → `X-Auth-Email`/`X-Auth-Key` on `/user` with email from `cf_email` or `account`; absent label → token path on `/tokens/verify`. An unprefixed value is never auto-routed to the global-key form.
- Freshness: second `test` inside the TTL → `cached: true`, zero outbound requests; past the TTL → live egress.
- Missing item: `storeGet` not-found → `could_not_test`/`item_missing`.
- Transport posture: `HTTPS_PROXY` set in env → request still goes direct (assert dial target); a 301 from the mock → `could_not_test`, zero redirect follows; no `InsecureSkipVerify` in the diff.
- Retry-After abuse: mock returns `Retry-After: 99999999` → stored `retry_after_ms` is capped.
- Locked store: `storeGet` returns `errNativeLocked` → `code=locked`; stub unreachable session → `session_unreachable`.
- Non-leak: mock endpoint reflects the `Authorization` header in its error body → secret never appears in `TestResult` fields, error strings, or `WriteLog` output (precedent: ipc_test.go:120-122).
- GitHub expiry: `github-authentication-token-expiration` header parsed into `KeyExpiry`; header ≈ now is distrusted per the known bug.

**Verification:** `engine/tester_test.go` green under `make test`; registry dispatch provable without real egress.

### U2. Metadata sidecars and list enrichment

**Goal:** `labels.json` + `tests.json` persistence and the enrichment step that puts labels and `last_test_*` onto `Item` for every list surface.

**Requirements:** R1, R2, R9 (persistence half), R12; implements KTD1.

**Dependencies:** U1 (verdict type to persist).

**Files:**
- `engine/keymeta.go` — sidecar load/save + flock'd RMW helpers
- `engine/keymeta_test.go`
- `engine/analytics.go` — `EnrichItemsWithLabels`, `EnrichItemsWithTestResults`
- `engine/keyring.go` — `Item` gains `Type`, `Provider`, `LastTestVerdict`, `LastTestReason`, `LastTestAt`, `LastTestProvider`, `LastTestKeyExpiry`
- `engine/analytics_test.go` additions

**Approach:**
1. `labels.json` maps `statKey(service, account)` → `{type, provider}`; `tests.json` maps the same → `TestResult`. Both live beside `flags.json` via `ensureLogDir`, 0600, atomic temp+rename, `.bak` on corruption — clone `updateFlags`'s flock discipline (flags.go:79-104).
2. `EnrichItemsWithLabels`/`EnrichItemsWithTestResults` follow `EnrichItemsWithFlags` (analytics.go:279-292) and slot into `listWithUsageStatus` (analytics.go:335-369), so CLI `ls`, IPC `list`, and `omaseal_list` all gain the fields at once. `EnrichItemsWithTestResults` additionally suppresses `last_test_*` for ASK-policy items when no agent session is active (KTD4b — the waiver covers the live verdict, not permanent list disclosure).
3. `Item` fields are additive `omitempty` — format-stability precedent in `docs/design/native-store.md` (index/flags additions are forward-compatible).

**Test scenarios:**
- Happy path: labeled item → `ls --json`/list payload shows `type`, `provider`, `last_test_*`; unlabeled item → fields absent.
- Concurrent writers: two goroutines update different keys in `tests.json` → both survive (flock RMW), no torn file.
- Corrupt sidecar → `.bak` written, empty map returned, list still works.
- DENY-filtered list: `manifestDenies` filtering unchanged — DENY items' `last_test_*` never reach `omaseal_list` output.
- Replica read: sidecar loads on a replica config for enrichment; writes are refused path is exercised in U3.

**Verification:** enrichment visible on all three list surfaces in tests; `make test` green.

### U3. CLI: `label`, `set` label flags, `test`, `test --all`

**Goal:** The full command surface — labeling writes plus single and bulk test with spec exit codes and NDJSON progress.

**Requirements:** R1, R2 (`ls` display), R3, R4, R5, R8, R9, R10, R11, R15; implements KTD5, KTD7, KTD8, KTD9.

**Dependencies:** U1, U2.

**Files:**
- `engine/cli.go` — `cmdSpec` entries (`label` in groupSecrets; `test` after `unflag`), `rewrite`/`legacyArgv` wiring
- `engine/main.go` — `runLegacy` cases, `handleLabel`, `handleTest`, `ls` type/badge columns in `handleList`
- `engine/cli_test.go`, `engine/cli_stable_test.go`, `engine/run_test.go` additions
- `SUBMISSION.md`, `README.md` — egress disclosure per KTD2

**Approach:**
1. `omaseal label <svc> <acct> --type api-key --provider <p>` writes `labels.json`; bare `label` prints current labels; `--clear` removes. `set --provider/--type` calls the same writer after a successful `set`. Refuse on `replica` configs (writes hit `replica_readonly` semantics).
2. `handleTest`: `argCredentialsLoose`-style parsing; `#`-prefix args route through the #109 resolver only when it has merged — otherwise no special branch and the existing arg parser rejects `#` input naturally (no speculative stub).
3. `test --all`: iterate `labels.json` for `type=api-key` + known provider, apply `--provider`/`--limit` filters, manifest-DENY exclusion, and freshness-TTL skip (resume — KTD5); `storeGet` not-found items are skipped and excluded from `total`. Run the KTD5 worker pool, write each verdict to `tests.json` as it completes, NDJSON `{"type":"progress"}` lines under `--json`, final summary `{completed,total,interrupted,counts_by_verdict}`.
4. `omaseal test <svc> <acct> --json` emits exactly the R14 verdict object (`verdict`, `provider`, `reason_class`, `retry_after_ms`, `tested_at`, `cached`) as a single JSON line — the contract U6's row action parses. `omaseal delete` clears the item's `labels.json`/`tests.json` entries so stale labels never enumerate.
5. Exit 0/1/2 per R4; per-item and summary output carries verdict + provider + `tested_at` + `flagged` marker for ROTATE items — never the key.
6. `ls`: add a TYPE/PROVIDER or `key` badge column and a `last_test` marker (e.g. `✓2d`/`✗2d`/`?2d` style text badge consistent with `flagMarker`), sourced from U2 enrichment.

**Test scenarios:**
- `label` round-trip: set provider → `ls --json` shows it; `--clear` removes; missing args → usage error exit 2.
- `set --provider` stores the label alongside the secret in one invocation.
- `test` single: happy/invalid/could-not-test map to exit 0/1/2 (run through `runBinary`/`testBinary` per cli_stable_test.go precedent).
- `test --all`: N labeled items → summary counts correct; mixed verdicts → exit 2 when any could-not-test, 1 when any invalid and none untestable, 0 all-valid (pin this precedence in a test); a stale label for a deleted item is skipped and excluded from `total`.
- `omaseal delete` on a labeled tested item clears its sidecar entries — a subsequent `--all` no longer enumerates it.
- Bulk exclusions: unlabeled items skipped; manifest-DENY items absent from results; `[ROTATE]` item included and `flagged:true` in its result.
- `--provider` filter narrows the run to that provider's items.
- `--json` stream: progress lines precede summary; each is independently parseable JSON.
- `ls` shows label/badge/verdict marker for a labeled tested item and nothing new for unlabeled.
- `#`-alias arg → exercised against the #109 resolver when available, otherwise a clear unsupported-input error.

**Verification:** exit codes and output shapes asserted via compiled-binary tests; `make test` green; disclosure text present in SUBMISSION.md/README.

### U4. MCP tools and agent policy

**Goal:** `omaseal_test` + `omaseal_test_all` over MCP with the KTD4 policy model and structured verdict output.

**Requirements:** R9, R10, R11, R14; implements KTD4, KTD5.

**Dependencies:** U1, U2 (result shape + DENY-filtered enumeration).

**Files:**
- `engine/mcp.go` — tool schemas, `callMCPTool` cases, `checkManifestPolicyForTest`, `toolOperation` entries, `mcpInstructions`
- `engine/mcp_test.go`, `engine/mcp_policy_test.go` additions

**Approach:**
1. `omaseal_test(service, account)` → verdict JSON per R14, including `cached:true` when serving a fresh-enough persisted verdict (the KTD4 TTL defines `cached`); `omaseal_test_all(provider?)` → `{completed,total,interrupted,counts_by_verdict}` (bounded synchronous run per KTD5).
2. `toolOperation` gains `"test"`/`"test_all"` → `CheckAgentOperation` (global mode lock refuses); `checkManifestPolicyForTest` = DENY refuses, ALLOW/ASK proceed without a session prompt; `omaseal_test_all` additionally requires an unlocked session per KTD4.
3. Bulk enumeration filters via `manifestDenies` exactly like `omaseal_list` (mcp.go:503-513) — DENY items produce no row.
4. `mcpInstructions` gains a `test` paragraph: when to test vs. get, the three verdict classes, the `valid`-means-authenticates semantics (R3), and that results are cached and visible in `omaseal_list`.

**Test scenarios:**
- `omaseal_test` → JSON verdict; response `Content` contains no secret bytes (assert against a reflecting mock).
- DENY item: single test → `manifest_denied` code; absent from `test_all` results.
- Unlisted item (fallback ASK) with unlocked store → test succeeds (KTD4 waiver).
- Global mode `lock` → refused before any egress; locked store → `locked`/`agent_unauthorized`, no egress attempted.
- Bulk partial: inject a mid-run failure → completed items already persisted to `tests.json`; response reports `interrupted`.
- `TestMCPInstructionsCoverUnlockCodes` still passes; instructions mention `test`.
- `omaseal_list` includes `last_test_*` for tested items, DENY-filtered.
- `omaseal_test_all` without an unlocked session → refused before any egress.
- Session keep-alive: a bulk run over N items does not slide the unlock window per item — `renewUnlockWindow` fires at most once per call (verify against `agent.go` renewal hook).
- Stats: `access … op=test` lines parse under `accessLogRe` and respect `manifestDeniesPayload` filtering — verification reads never appear as disclosures for DENY items.

**Verification:** MCP tests green; instructions coverage test updated if it asserts tool lists.

### U5. IPC `test` verb

**Goal:** Additive `test` method on the trusted IPC channel for completeness per the issue's seams.

**Requirements:** R13 (verb half), R3.

**Dependencies:** U1.

**Files:**
- `engine/ipc.go` — `case "test"` in `ipcDispatch`, response fields `Verdict`, `TestedAt`, `Provider`, `Reason`
- `engine/ipc_test.go` additions

**Approach:** One new switch case calling `TestSecret` via `refAwareCredentials`; verdict fields are additive to `ipcResponse`. IPC `test` honors store lock and manifest DENY but waives ASK per KTD4 — egress is a new capability class and must not be freer than the MCP path just because the channel is otherwise ungated. No bulk verb — bulk is CLI/MCP-owned per KTD9.

**Test scenarios:**
- `test` over IPC → `OK` + verdict fields; error path → `Error`/`Code` with no secret bytes (mirroring the existing non-leak assertion at ipc_test.go:120-122).
- Unreachable session → `code=session_unreachable`, not `locked`.
- Unknown provider → `could_not_test`/`provider_unsupported`.

**Verification:** ipc tests green under `make test`.

### U6. Panel UX

**Goal:** Per-row Test action, Test-all with live progress, and verdict/label badges — verdict-only data reaching QML, consistent with the panel's no-secret-in-memory rule.

**Requirements:** R2, R13; implements KTD9, KTD10.

**Dependencies:** U2 (badges read `last_test_*` via `list --json`), U3 (CLI verbs the panel spawns).

**Files:**
- `SecretsView.qml` — per-row Test button + badge text
- `PanelJobs.qml` — `testProc` (single) + `testAllProc` (NDJSON progress parse), job coalescing per `pendingCopy`/`pendingDel` precedent
- `PanelModel.qml` — `lastTest*` fields on model rows
- `AddEditForm.qml` — optional provider choice-list field writing `set --type api-key --provider <p>`
- `scripts/check-panel.sh` / packaging file lists — only if a new QML sibling is added

**Approach:**
1. Row button renders only on rows carrying a `provider` label (unlabeled rows get no Test affordance), signals up (`copyRequested`/`deleteRequested` precedent) → `jobs.testSecret(service, account)` → `["omaseal","test",svc,acct,"--json"]` → parses the U3 verdict-object line → refresh that row's badge; inline result `valid`/`invalid`/`unreachable` + relative timestamp. A `locked`/`session_unreachable` result surfaces via `noticeSet` ("Vault locked — unlock to test") — never an `unreachable` badge, no auto-unlock prompt.
2. Test-all is a header action beside the keybind hints with a keybind consistent with the j/k/x/e conventions; it spawns `["omaseal","test","--all","--json"]` and parses NDJSON progress lines to update badges live, driving `noticeSet` as `Testing keys… n/total` and ending on the summary's counts. `began`-flag sentinel for spawn failure (PanelJobs.qml:38-42 precedent). `onExited` maps exit 0/1/2 to completed-run outcomes — parse the summary JSON for verdict counts; failure notices are reserved for spawn failure or unparseable output (exit 1 means "found invalid keys," not an error).
3. Badges: text only, theme colors (`root.fg`/`dim`/`readableAccent`/`urgent`), no emoji, `Text.PlainText`, elided — DESIGN.md rules; verdict text appended to the existing sub-label `parts` join.
4. Provider field in `AddEditForm.qml` is a fixed choice list matching the registry (`openrouter`, `groq`, `github`, `cloudflare`) plus blank-for-none, reusing the existing dropdown pattern; a non-empty selection writes `set --type api-key --provider <p>` together at save so panel-labeled items enter bulk enumeration.

**Test scenarios:**
- Live-load check in `~/.config/omarchy/plugins/` (per `docs/solutions/developer-experience/qml-sibling-split-silent-load-failures.md` — qmllint alone is not verification): panel loads, rows render badges.
- Row Test on a labeled item → badge updates to the verdict; unlabeled rows show no Test button; locked store → `noticeSet` locked message, not an `unreachable` badge.
- Test-all updates badges incrementally as progress lines arrive; spawn failure surfaces instead of hanging silently.
- `scripts/check-panel.sh` passes (boundary declarations + packaging file lists if a sibling file was added).

**Verification:** `make test` green, `check-panel.sh` green, live panel load exercised — the panel spawns the real CLI, so behavior follows U3's tested surface.

---

## Verification Contract

| Gate | Command | Applies to |
|---|---|---|
| Engine tests | `make test` (`cd engine && go test ./...`) | all units |
| Coverage smoke | `make test-cover` | regression check, no new failures |
| Panel guards | `scripts/check-panel.sh` | U6, any new QML file |
| Live panel load | install into `~/.config/omarchy/plugins/` and open | U6 |
| Secret non-leak | assertions inside U1/U4/U5 tests | verdict paths |

The proving tests are the U1 registry contract tests, U3's compiled-binary exit-code tests, and U4's policy tests — the feature is correct only if verdicts classify right and no secret bytes cross a boundary.

---

## Definition of Done

- All units' test scenarios pass under `make test`; no regressions.
- No key material or provider response body appears in stdout, stderr, `omaseal.log`, IPC/MCP payloads, or `tests.json` — asserted by tests, not just reviewed.
- Exit codes 0/1/2 behave per R4 including bulk mixed-verdict precedence.
- DENY-manifest items refuse single test, are absent from bulk results, and their `last_test_*` never reaches any list surface.
- Transport posture asserted in tests: `HTTPS_PROXY` ignored, zero redirect follows, no `InsecureSkipVerify` in the diff, `retry_after_ms` capped.
- `omaseal_test_all` refuses without an unlocked session; bulk reads do not slide the unlock window per item.
- `ls`, `omaseal_list`, IPC `list`, and the panel all show labels and cached verdicts through the shared enrichment.
- `SUBMISSION.md`/README disclose the new egress; `mcpInstructions` documents `test`.
- `scripts/check-panel.sh` passes; panel verified by live load, not qmllint.
- Manual live-fire acceptance: one real key per registry provider exercised against the true endpoint, verdict recorded — mocks prove the harness, not the contract.
- No abandoned-attempt code, dead helpers, or scaffolding left in the diff.

---

## Open Questions

### From 2026-12-22 review

- **Registry coverage vs the real vault (P1, deferred from doc review).** What fraction of the ~1000 items are API keys for the four pinned providers? An inventory audit before U1 lands settles whether `openrouter`/`groq`/`github`/`cloudflare` delivers meaningful launch coverage — expand or re-scope R6 if thin.
- **Prefix-inference label suggestion (P2, deferred from doc review).** Should `omaseal label` (or a `--suggest` mode) propose `provider` from the registry's key-prefix allowlists so the vault labels in one pass instead of per-item manual work? Changes bulk adoption cost materially; adds a UX surface — scope call before U3.
