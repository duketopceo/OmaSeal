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
- Passphrase supplied through `OMASEAL_PASSPHRASE`, or via an active Blood session.

### Agent session (`store.blood`, `cli.blood`)
- Explicit `agent unlock` verifies the passphrase before writing a session. `get` and `get --version` with `OMASEAL_PASSPHRASE` decrypt in memory and never mint a session.
- Fixed 900-second TTL. Expired sessions are ignored and cleaned up; corrupt sessions are ignored and left untouched until lock or a successful explicit unlock.
- Runtime directory order: `$XDG_RUNTIME_DIR/omaseal-blood`, else `$TMPDIR/omaseal-blood-<uid>` (or `omaseal-blood` if the effective UID is unavailable), else `$HOME/.run/omaseal-blood`.
- Runtime directory is `0700`; files are `0600`. `native-session.json` is one atomically replaced file containing the ephemeral age key, expiry, and base64 age ciphertext. `session-start` records the unlock time.
- Session runtime is deliberately separate from Go OmaSeal's `omaseal` runtime directory. Blood does not read or write Go agent policy or Go agent session files.
- `agent lock` deletes Blood session files and reports an error if removal fails; it does not claim success while a session file remains. Concurrent unlocks converge on one complete session file.
- The session JSON contains the ephemeral key needed to decrypt the identity. It protects against offline storage reads, not against another process running as the same user. This is the same local threat model as Go's native session pair; it is not a keychain or presence boundary.
- No keychain, biometric gate, TTY prompt, Go-compatible agent policy mode, separate agent grant file, keep-alive renewal, or sliding expiry.

### CLI (`cli.blood`, built as `blood/cli`)
- `init`, `set`, `get`, `get --version N`, `getver N`, `history`, `del`/`delete`, `purge`.
- `list [service] [--json]`.
- `recipients local`, `recipients list [--json]`, `recipients add <age1...> --name <name>`, `recipients rm <name|age1...>`.
- `agent unlock [--passphrase-stdin]`, `agent lock`, `agent status [--json]`.
- Hidden differential test commands: `age-keygen`, `age-encrypt-x25519`, `age-decrypt-x25519`, `age-encrypt-scrypt`, `age-decrypt-scrypt`.
- Errors use `error [code]: message` and exit status 1; usage errors exit 2.

### Reference parity tool (`parity/`)
- Go tool using `filippo.io/age` v1.3.2 for differential checks against the Blood implementation.
- Go OmaSeal CLI is built from the existing `engine/` module as the native-store interoperability oracle.

## Not implemented or cut from this rewrite

This list is intentional scope, not a claim of completeness:

- No GUI: no QML/Qt, Swift/macOS app, menubar, TUI, or desktop integration.
- No daemon or IPC: no Unix socket protocol, D-Bus Secret Service, platform keychain, biometric unlock, or separate agent runtime.
- No interactive passphrase prompt; use `OMASEAL_PASSPHRASE` or `agent unlock --passphrase-stdin`/env. No keychain-backed unlock.
- No Go-compatible agent policy (`open`/`ask`/`lock`), separate agent grant file, keep-alive renewal, or sliding session window.
- No Tailscale device sync, file sync, conflict resolution, backup/restore, import/migrate, doctor, selftest, logs, setup wizard, or MCP server.
- No Hermes-native plugin packaging, API-key health sweep/expiry lifecycle, or provider integrations.
- No flags, labels, hit counters, sort modes, tests sidecar, external-store backend, audit logging, telemetry, or full configuration parity.
- No cross-platform validation beyond the tested arm64 macOS host; no Windows/Linux D-Bus verification.
- Go `getver` is not a registered command; `get --version N` is the supported Go equivalent. Blood supports both.

The branch therefore provides a tested cryptographic/store/CLI/session slice, not a feature-complete OmaSeal rewrite. It must not replace `main` or ship to users without an independent security review, remaining feature work, and release sign-off.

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
... 12 age rejection checks passed ...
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
ok reject: unknown store format refused
ok legacy read/upgrade and unknown-format refusal
== blood agent session ==
ok reject: blood get without passphrase or session
ok reject: blood unlock without passphrase
ok reject: blood unlock wrong passphrase
ok reject: blood get after lock
ok reject: blood get with env does not mint session
ok reject: blood expired session ignored
ok reject: blood corrupt session ignored without passphrase
ok reject: blood corrupt session not replaced by env get
ok reject: blood lock removal failure reported
ok agent unlock/status/lock, expiry, wrong passphrase, corrupt session, concurrent unlock, TMPDIR fallback, lock failure, Go runtime isolation
== result ==
parity checks passed; failures: 0
```

The 51 positive age checks cover binary plaintext sizes 0, 1, 63, 64, 65, 65,535, 65,536, 65,537, 131,072, and 200,001 bytes. Each size is checked across Go-to-Blood and Blood-to-Go X25519 encryption/decryption using both Go-generated and Blood-generated keys. Scrypt checks cover sizes 0, 1, 64, 65,536, and 131,072 at logN 10, plus Blood encrypt at logN 18 decrypted by Go.

The native-store checks verify Blood-created versions read by Go, Go-written versions read by Blood, cross-language history, JSON list parsing, recipient add/list/rm read by Go, replica mutation refusal with reads still allowed, legacy format 1 readability and upgrade, and unknown-format refusal.

The session checks verify plain and JSON status, directory/file permissions, warm `get` and `get --version`, wrong-passphrase refusal without replacing an existing session, explicit lock cleanup, environment-passphrase reads not minting a session, expired-session cleanup, corrupt embedded ciphertext rejection, replacement by explicit unlock, concurrent double unlock leaving a usable session, `$TMPDIR` fallback using the UID suffix, and lock failure reporting when the runtime directory is read-only while the session file remains. A recursive diff confirms Blood does not modify Go's runtime directory.

## Benchmark

Last valid run: `RUNS=8 WARMUP=2 ./scripts/bench.sh`. All fixtures, keys, passphrases, and stores were ephemeral and isolated under a temporary directory. Results are CLI wall-clock times in milliseconds on the host above; they measure process-level behavior, not library-only cryptography.

A rerun after the lock-failure reporting patch was discarded. Unrelated host load (1-minute load average 149–215) produced an impossible 0.00 ms Go median and large variance. That patch did not touch age or store benchmark paths, and the Blood binary remained 766,704 bytes. Session parity was rerun after the patch and passed.

| Case | Runs | Mean ms | Median ms | Min ms | Max ms | Stddev ms | Peak RSS MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| age-x25519-encrypt-1MiB-go | 8 | 6.60 | 5.03 | 3.69 | 15.54 | 3.79 | 6.6 |
| age-x25519-encrypt-1MiB-blood | 8 | 18.18 | 17.16 | 15.46 | 26.60 | 3.56 | 6.5 |
| age-x25519-decrypt-1MiB-go | 8 | 5.66 | 5.26 | 5.00 | 7.73 | 0.92 | 10.4 |
| age-x25519-decrypt-1MiB-blood | 8 | 17.99 | 17.62 | 14.03 | 23.01 | 2.72 | 4.5 |
| age-scrypt10-encrypt-64KiB-go | 8 | 6.64 | 5.91 | 3.22 | 12.27 | 3.40 | 6.9 |
| age-scrypt10-encrypt-64KiB-blood | 8 | 20.26 | 19.41 | 17.39 | 23.27 | 2.21 | 3.6 |
| age-scrypt10-decrypt-64KiB-go | 8 | 6.22 | 6.11 | 4.72 | 8.97 | 1.36 | 6.9 |
| age-scrypt10-decrypt-64KiB-blood | 8 | 16.43 | 16.50 | 15.68 | 17.34 | 0.54 | 3.5 |
| age-scrypt15-encrypt-0B-go | 8 | 69.81 | 69.39 | 63.70 | 76.97 | 5.00 | 38.2 |
| age-scrypt15-encrypt-0B-blood | 8 | 77.34 | 75.63 | 71.58 | 83.92 | 4.85 | 34.3 |
| age-scrypt15-decrypt-0B-go | 8 | 66.79 | 65.13 | 62.07 | 78.56 | 5.54 | 38.5 |
| age-scrypt15-decrypt-0B-blood | 8 | 74.97 | 73.33 | 71.23 | 82.12 | 3.70 | 34.3 |
| store-set-go | 8 | 17.14 | 16.61 | 14.38 | 22.61 | 2.54 | 14.6 |
| store-set-blood | 8 | 17.59 | 16.15 | 13.83 | 23.70 | 3.34 | 7.1 |
| store-get-go | 8 | 10.43 | 9.76 | 6.82 | 15.57 | 2.88 | 14.6 |
| store-get-blood | 8 | 9.12 | 8.82 | 4.58 | 16.55 | 3.75 | 7.2 |
| store-get-blood-cold | 8 | 508.74 | 509.31 | 494.07 | 521.19 | 9.56 | 258.4 |
| agent-unlock-blood | 8 | 529.29 | 526.15 | 514.71 | 550.38 | 12.71 | 258.4 |
| agent-status-blood | 8 | 6.85 | 6.60 | 3.95 | 11.00 | 2.47 | 7.2 |
| store-list-json-go | 8 | 10.09 | 9.35 | 6.99 | 14.20 | 2.64 | 14.7 |
| store-list-json-blood | 8 | 5.35 | 5.08 | 2.56 | 10.23 | 2.55 | 7.2 |
| store-history-go | 8 | 6.66 | 6.93 | 5.81 | 7.23 | 0.56 | 14.5 |
| store-history-blood | 8 | 3.67 | 2.88 | 2.14 | 8.57 | 2.14 | 7.2 |

Binary sizes: Blood CLI 766,704 bytes; Go CLI 19,489,378 bytes; Go age parity tool 3,962,914 bytes.

Interpretation and limits:

- Age crypto is the cleanest comparison: the same algorithms and fixtures are run through process-level CLIs. Go wins all age cases. Blood is roughly 2–3× slower on X25519 and logN 10 scrypt, and about 9–13% slower on logN 15 scrypt.
- `store-get-*` warm rows both use an active unlocked session. Blood was 8.82 ms median versus Go 9.76 ms in the final run; an earlier Blood run was 5.28 ms versus 9.62 ms. The spread is dominated by startup noise, so treat warm `get` as roughly tied rather than a Blood cryptography win.
- `store-get-blood-cold` locks before each run and pays scrypt logN 18 identity unwrap plus envelope decrypt: 509.31 ms median. `agent-unlock-blood` pays the same KDF and seeds the session: 526.15 ms median. Go cold reads were not benchmarked separately, so no cold comparison is claimed.
- Go used its native/agent session behavior; Blood used its own 900-second native session. Both are warm-session CLI paths, but not identical session implementations.
- `store-set-*` is roughly tied. `store-list-*` and `store-history-*` are metadata operations and do not unwrap the identity.
- The Go store was initialized from a reference age fixture and unlocked once via `agent unlock --passphrase-stdin` before timing. Blood initialized and unlocked through its own CLI.
- Hyperfine warns that some runs are under 5 ms, where shell/process startup noise dominates. Do not over-read small differences.
- Build outputs are compiler-cache dependent; benchmark numbers are not a clean-room build-time comparison.
- Re-run with `RUNS=8 WARMUP=2 ./scripts/bench.sh`; requirements: Blood 0.0.23, Go 1.25+ (tested 1.27.4), `python3`, `hyperfine`, and access to the Go module cache/network for first-time Go downloads.

## Follow-up risks

1. Independent cryptographic review is mandatory before any production use. `std.crypto` itself is documented by Blood as pre-alpha/unaudited.
2. Harden the session design: validate runtime-directory ownership/trust, add keychain or presence-gated unlock, and decide whether to support Go agent policy, separate agent grants, keep-alive renewal, and sliding expiry. The current session JSON is same-UID key material, not a security boundary against same-user processes.
3. Expand unit tests for store serialization, escaping, tombstones, purge, recipient edge cases, malformed headers, and session edge cases beyond the current differential coverage.
4. Implement or explicitly decide against the cut feature list, especially transport sync, TTY/keychain unlock, health sweeps, and Hermes packaging.
5. Validate on Linux and Windows if cross-platform release is intended.
