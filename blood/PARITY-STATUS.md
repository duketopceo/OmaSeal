# OmaSeal in Blood — parity status

**Status: pre-alpha, unaudited, not for production use, not released.**
This branch is a bounded Blood rewrite of OmaSeal's cryptographic and native-store core. It is not a complete replacement for OmaSeal.

- Branch: `feat/omaseal-in-blood`, based on `main` at `a5c7c2c`.
- Compiler used: `blood 0.0.23 (#d1b78d0b, store vintage #ce5d0f30)`.
- Host: Apple M1 Max, arm64, macOS 27.0; Go `go1.27.4 darwin/arm64`; hyperfine 2.0.0.
- No merge to `main`, release, or production deployment was performed.

## Implemented

### age v1 core (`age.blood`)
- Bech32 identity and recipient encoding (`AGE-SECRET-KEY-1...`, `age1...`).
- X25519 and scrypt recipient stanzas, header construction and authentication, exact MAC verification, STREAM payload encryption/decryption with 64 KiB chunks, and standard base64 framing.
- Public APIs for key generation, parsing/formatting, encrypt/decrypt, and work-factor selection.
- Uses Blood's `std.crypto` primitives. Both this implementation and `std.crypto` are unaudited; do not treat this as production cryptography.

### Native store (`store.blood`)
- State root: `$XDG_STATE_HOME/omaseal/native` (default `~/.local/state/omaseal/native`).
- Files: `identity.age`, `identity.pub`, `store.json`, `store.lock`, optional `recipients.json`.
- Format 2 read/write; legacy format 1 read with upgrade on next write; unknown formats refused.
- Secure directory/file permissions (`0700` directory, `0600` files where supported), exclusive `flock`, atomic durable replacement through `std.sys.Fs.write`.
- Encrypted secret envelopes (`s`, `a`, `v` binding), version history, tombstones, purge, version retrieval, metadata listing, key escaping, replica read-only refusal.
- Additional age recipients stored in `recipients.json` are read and included in new envelope encryption; recipient changes are refused on replica stores.
- Passphrase supplied through `OMASEAL_PASSPHRASE`; there is no interactive TTY or keychain unlock.

### CLI (`cli.blood`, built as `blood/cli`)
- `init`, `set`, `get`, `get --version N`, `getver N`, `history`, `del`/`delete`, `purge`.
- `list [service] [--json]`.
- `recipients local`, `recipients list [--json]`, `recipients add <age1...> --name <name>`, `recipients rm <name|age1...>`.
- Hidden differential test commands: `age-keygen`, `age-encrypt-x25519`, `age-decrypt-x25519`, `age-encrypt-scrypt`, `age-decrypt-scrypt`.
- Errors use `error [code]: message` and exit status 1; usage errors exit 2.

### Reference parity tool (`parity/`)
- Go tool using `filippo.io/age` v1.3.2 for differential checks against the Blood implementation.
- Go OmaSeal CLI is built from the existing `engine/` module as the native-store interoperability oracle.

## Not implemented or cut from this rewrite

This list is intentional scope, not a claim of completeness:

- No GUI: no QML/Qt, Swift/macOS app, menubar, TUI, or desktop integration.
- No daemon or IPC: no Unix socket protocol, D-Bus Secret Service, platform keychain, biometric unlock, or agent session runtime.
- No interactive passphrase prompt or keychain-backed unlock; `OMASEAL_PASSPHRASE` is required for every Blood invocation that needs the identity.
- No Tailscale device sync, file sync, conflict resolution, backup/restore, import/migrate, doctor, selftest, logs, setup wizard, or MCP server.
- No Hermes-native plugin packaging, API-key health sweep/expiry lifecycle, or provider integrations.
- No flags, labels, hit counters, sort modes, tests sidecar, external-store backend, audit logging, telemetry, or full configuration parity.
- No cross-platform validation beyond the tested arm64 macOS host; no Windows/Linux D-Bus verification.
- Go `getver` is not a registered command; `get --version N` is the supported Go equivalent. Blood supports both.

The branch therefore provides a tested cryptographic/store/CLI slice, not a feature-complete OmaSeal rewrite. It must not replace `main` or ship to users without an independent security review, remaining feature work, and release sign-off.

## Validation evidence

Commands were run from `/Users/lukekimball/Documents/Dev/github/duketopceo/OmaSeal-in-blood/blood` unless noted.

### Compiler checks

```text
$ /Users/lukekimball/.blood/bin/blood check
ok: check

$ /Users/lukekimball/.blood/bin/blood test
ok listed=0 picked=3 executed=3 passed=3 failed=0 skipped=0 refused=0

$ /Users/lukekimball/.blood/bin/blood build
ok: built omaseal.cli.main -> cli
```

The three in-language Blood tests cover Bech32 round-trip, X25519 age round-trip, and scrypt empty plus 140,000-byte chunked round-trip.

### Cross-language parity script

```text
$ ./scripts/parity.sh
== blood checks ==
ok: check
ok listed=0 picked=3 executed=3 passed=3 failed=0 skipped=0 refused=0
ok: built omaseal.cli.main -> cli
== age cross-language positive checks ==
age positive checks: 51
== age negative checks ==
ok reject: go x25519 wrong identity
ok reject: blood x25519 wrong identity
ok reject: go scrypt wrong passphrase
ok reject: blood scrypt wrong passphrase
ok reject: go decrypt blood x25519 tampered payload
ok reject: blood decrypt go x25519 tampered payload
ok reject: go decrypt blood scrypt tampered payload
ok reject: blood decrypt go scrypt tampered payload
ok reject: go decrypt blood x25519 tampered mac
ok reject: blood decrypt go x25519 tampered mac
ok reject: go decrypt blood scrypt tampered mac
ok reject: blood decrypt go scrypt tampered mac
== native store interop ==
ok cross-language set/get/history/list
== recipients interop ==
ok recipients add/list cross-read
== replica refusal ==
ok reject: blood replica set refused
ok reject: blood replica recipients add refused
ok reject: blood replica recipients rm refused
ok replica mutations refused, reads allowed, recipients rm works
== legacy format 1 upgrade and unknown format refusal ==
ok legacy read/upgrade and unknown-format refusal
== result ==
parity checks passed; failures: 0
```

The 51 positive age checks cover binary plaintext sizes 0, 1, 63, 64, 65, 65,535, 65,536, 65,537, 131,072, and 200,001 bytes. Each size is checked across Go-to-Blood and Blood-to-Go X25519 encryption/decryption using both Go-generated and Blood-generated keys. Scrypt checks cover sizes 0, 1, 64, 65,536, and 131,072 at logN 10, plus Blood encrypt at logN 18 decrypted by Go.

The native-store checks verify Blood-created versions read by Go, Go-written versions read by Blood, cross-language history, JSON list parsing, recipient add/list/rm read by Go, replica mutation refusal with reads still allowed, legacy format 1 readability and upgrade, and unknown-format refusal.

## Benchmark

Final run: `RUNS=8 WARMUP=2 ./scripts/bench.sh`. All fixtures, keys, passphrases, and stores were ephemeral and isolated under a temporary directory. Results are CLI wall-clock times in milliseconds on the host above; they measure process-level behavior, not library-only cryptography.

| Case | Runs | Mean ms | Median ms | Min ms | Max ms | Stddev ms | Peak RSS MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| age-x25519-encrypt-1MiB-go | 8 | 7.47 | 6.78 | 5.80 | 12.46 | 2.19 | 6.6 |
| age-x25519-encrypt-1MiB-blood | 8 | 20.02 | 16.96 | 15.51 | 37.01 | 7.23 | 5.5 |
| age-x25519-decrypt-1MiB-go | 8 | 6.19 | 6.07 | 5.06 | 8.37 | 1.03 | 10.4 |
| age-x25519-decrypt-1MiB-blood | 8 | 19.55 | 18.64 | 15.41 | 28.69 | 4.41 | 4.5 |
| age-scrypt10-encrypt-64KiB-go | 8 | 6.08 | 5.12 | 4.75 | 12.12 | 2.47 | 6.7 |
| age-scrypt10-encrypt-64KiB-blood | 8 | 15.58 | 14.49 | 13.06 | 23.59 | 3.41 | 3.5 |
| age-scrypt10-decrypt-64KiB-go | 8 | 6.54 | 6.41 | 4.62 | 9.02 | 1.69 | 6.8 |
| age-scrypt10-decrypt-64KiB-blood | 8 | 17.54 | 16.68 | 15.04 | 23.82 | 2.72 | 3.3 |
| age-scrypt15-encrypt-0B-go | 8 | 67.86 | 64.99 | 63.38 | 80.61 | 6.27 | 38.2 |
| age-scrypt15-encrypt-0B-blood | 8 | 76.60 | 76.88 | 74.79 | 78.50 | 1.39 | 34.3 |
| age-scrypt15-decrypt-0B-go | 8 | 78.91 | 66.68 | 64.24 | 168.05 | 36.05 | 38.3 |
| age-scrypt15-decrypt-0B-blood | 8 | 79.69 | 75.78 | 70.95 | 100.26 | 10.65 | 34.3 |
| store-set-go | 8 | 15.43 | 15.37 | 13.71 | 19.06 | 1.66 | 14.7 |
| store-set-blood | 8 | 15.23 | 15.42 | 12.91 | 17.44 | 1.44 | 7.1 |
| store-get-go | 8 | 9.92 | 9.61 | 8.21 | 13.58 | 1.66 | 14.6 |
| store-get-blood | 8 | 505.96 | 506.20 | 500.86 | 509.57 | 3.00 | 258.4 |
| store-list-json-go | 8 | 8.92 | 8.21 | 7.15 | 15.41 | 2.68 | 14.5 |
| store-list-json-blood | 8 | 4.91 | 4.86 | 3.36 | 6.14 | 1.08 | 7.2 |
| store-history-go | 8 | 9.42 | 9.26 | 7.90 | 11.49 | 1.18 | 14.4 |
| store-history-blood | 8 | 3.73 | 3.48 | 2.71 | 5.14 | 0.82 | 7.2 |

Binary sizes: Blood CLI 750,016 bytes; Go CLI 19,489,378 bytes; Go age parity tool 3,962,914 bytes.

Interpretation and limits:

- Blood X25519 encrypt/decrypt and low-cost scrypt paths are slower in these CLI runs. scrypt logN 15 is close to Go; logN 18 `store-get-blood` is about 506 ms because Blood runs the KDF on every process invocation, while Go reuses an unlocked agent session.
- The Go store was initialized from a reference age fixture and unlocked once via `agent unlock --passphrase-stdin` before timing. Blood had no session and used `OMASEAL_PASSPHRASE` per invocation. This is a real feature gap, not an apples-to-apples crypto library comparison.
- `store-set-*` includes durable file writes and version growth; Blood varied between runs (one earlier run had a 49 ms mean due to outliers, this run was 15 ms). `store-list-*` and `store-history-*` are metadata operations and do not unwrap the identity.
- Hyperfine warns that some runs are under 5 ms, where shell/process startup noise dominates. Do not over-read small differences.
- Build outputs are compiler-cache dependent; benchmark numbers are not a clean-room build-time comparison.
- Re-run with `RUNS=8 WARMUP=2 ./scripts/bench.sh`; requirements: Blood 0.0.23, Go 1.25+ (tested 1.27.4), `python3`, `hyperfine`, and access to the Go module cache/network for first-time Go downloads.

## Follow-up risks

1. Independent cryptographic review is mandatory before any production use. `std.crypto` itself is documented by Blood as pre-alpha/unaudited.
2. Add an agent/session unlock path or reduce identity-unwrap cost; otherwise every `get` pays the scrypt KDF.
3. Expand unit tests for store serialization, escaping, tombstones, purge, recipient edge cases, and malformed headers beyond the current differential coverage.
4. Implement or explicitly decide against the cut feature list, especially transport sync, keychain/TTY unlock, health sweeps, and Hermes packaging.
5. Validate on Linux and Windows if cross-platform release is intended.
