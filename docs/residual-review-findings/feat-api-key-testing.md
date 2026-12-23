## Residual Review Findings

Source: `ce-code-review` run `20261223-114743-61743e01` on `feat/api-key-testing`
(base `a14aafa`, head `357667c`). Plan: `docs/plans/2026-12-22-001-feat-api-key-testing-plan.md`.
5 conf-100 findings were applied in `357667c`; the findings below remain.

### Filed

- P2 `engine/analytics.go:132` — op=test access lines counted as disclosures in stats → https://github.com/duketopceo/OmaSeal/issues/111
- P2 `engine/keymeta.go:99` — keymeta.go reimplements flags.go's flock'd JSON-map RMW → https://github.com/duketopceo/OmaSeal/issues/112
- P2 `engine/main.go:1022` — second SIGINT/SIGTERM can never terminate a stalled `test --all` run → https://github.com/duketopceo/OmaSeal/issues/113
- P2 `engine/main.go:1028` — bulk-test interrupt cause dropped: `firstErr` never surfaces → https://github.com/duketopceo/OmaSeal/issues/114
- P2 `engine/mcp.go:349` — `checkManifestPolicyForTest` copy-pastes `checkManifestPolicy`'s gate → https://github.com/duketopceo/OmaSeal/issues/115
- P2 `engine/tester.go:339` — provider classify sad-path branches have zero test coverage → https://github.com/duketopceo/OmaSeal/issues/116
- P2 `engine/tester.go:523` — `access op=test` lines written for attempts that never read the store → https://github.com/duketopceo/OmaSeal/issues/117
- P2 `engine/tester.go:563` — locked store returns cached verdict instead of `code=locked` → https://github.com/duketopceo/OmaSeal/issues/118
- P2 `PanelJobs.qml:575` — bulk-test progress stomps shared notice, hiding delete-confirm/copy feedback → https://github.com/duketopceo/OmaSeal/issues/119

### Filed — CodeRabbit review round (PR #120, 22 inline comments)

Bounded items were applied in-tree (sidecar reader/writer repair split, per-item manifest revalidation in runTestBatch, DENY verdict suppression in askVerdictSuppressor, partial-decode discard, cf-auth label invalidation, `--` flag terminator, paceProvider backoff re-check, Retry-After overflow clamp, MCP set invalidation warning, panel global-key option, test isolation, README X-Auth-Email disclosure). The design-level findings below remain:

- P2 `engine/keymeta.go` — `statKey` collides for names containing `/` → https://github.com/duketopceo/OmaSeal/issues/121
- P2 `engine/tester.go` — verdict not bound to the credential version that produced it → https://github.com/duketopceo/OmaSeal/issues/122
- P3 `engine/tester.go` — Cloudflare `success:false` envelope maps to `invalid` without auth-rejection evidence → https://github.com/duketopceo/OmaSeal/issues/123
- P3 `PanelModel.qml` — stale list snapshot can overwrite newer test verdicts → https://github.com/duketopceo/OmaSeal/issues/124

Duplicates of already-filed residuals (no new ticket): access-stats op=test classification → #111; access lines for non-reads → #117; cached verdict vs store lock → #118.

### Report-only (settled-conflict / advisory — not eligible for the apply path)

- P1 `engine/tester.go:236` — pacing clock and freshness cache are process-local; concurrent `test --all` runs multiply per-provider egress. Stamped `settled_conflict` against **KTD4** (process-local pacing was a settled plan decision). Report-only; revisit if multi-writer pacing ever lands.
- P2 `engine/mcp.go:665` — `omaseal_test_all` blocks the MCP loop for the whole sweep (advisory, human owner). Serial-by-design per the plan; an async/streaming shape is a product call.
