# OmaSeal in Blood — parity status

**Status: pre-alpha, unaudited, not for production use, not released.**
This branch is a bounded Blood rewrite of OmaSeal's cryptographic and native-store core. It is not a complete replacement for OmaSeal.

- Branch: `feat/omaseal-in-blood`, based on `main` at `a5c7c2c`.
- Compiler used: `blood 0.0.23 (#d1b78d0b, store vintage #ce5d0f30)`.
- Host: Apple M1 Max, arm64, macOS 27.0; Go `go1.27.4 darwin/arm64`; hyperfine 2.0.0.
- The owner approved merging to `main` after testing; no release or production deployment is covered.
- CI (`.github/workflows/ci.yml`, job `blood`) builds, tests and runs `parity.sh` and `security.sh` on Linux x86_64 and arm64 with Blood 0.0.23 pinned by SHA-256. The host and benchmark figures below are from the original macOS run.

## Implemented

### age v1 core (`age.blood`)
- Bech32 identity and recipient encoding (`AGE-SECRET-KEY-1...`, `age1...`).
- X25519 and scrypt recipient stanzas, header construction and authentication, exact MAC verification, STREAM payload encryption/decryption with 64 KiB chunks, and standard base64 framing.
- Public APIs for key generation, parsing/formatting, encrypt/decrypt, and work-factor selection. Scrypt work factors 1 to 19; higher ones are refused, although Go `age` accepts up to 22.
- Uses Blood's `std.crypto` primitives. Both this implementation and `std.crypto` are unaudited; do not treat this as production cryptography.

### Native store (`store.blood`)
- State root: `$XDG_STATE_HOME/omaseal/native` (default `~/.local/state/omaseal/native`).
- Files: `identity.age`, `identity.pub`, `store.json`, `store.lock`, optional `recipients.json`.
- Format 2 read/write; legacy format 1 read with upgrade on next write; unknown formats refused.
- Secure directory/file permissions (`0700` directory, `0600` files where supported), exclusive `flock`, atomic durable replacement through `std.sys.Fs.write`.
- Encrypted secret envelopes (`s`, `a`, `v` binding), version history, tombstones, purge, version retrieval, metadata listing, key escaping, replica read-only refusal.
- Additional age recipients stored in `recipients.json` are read and included in new envelope encryption. This CLI cannot change them: `recipients add`/`rm` are not supported because it cannot re-encrypt existing secrets (removal would not revoke access) and has no presence check for adding a key.
- Passphrase supplied through `OMASEAL_PASSPHRASE`, or via an active Blood session.

### Agent session (`store.blood`, `cli.blood`)
- Explicit `agent unlock` verifies the passphrase before writing a session. `get` and `get --version` with `OMASEAL_PASSPHRASE` decrypt in memory and never mint a session.
- A session is used, and reported by `agent status`, only for the store it was unlocked for: the same store directory (device and inode) and the same `identity.age`. Other stores fall back to the passphrase and leave it in place. Sessions from earlier builds name no store and are ignored (see `README.md`).
- Fixed 900-second TTL. Expired sessions are ignored and cleaned up; corrupt sessions are ignored and left untouched until lock or a successful explicit unlock.
- Linux only. The session directory is always `/dev/shm/omaseal-blood-<uid>`, never taken from the environment; it must be on tmpfs or ramfs, owned by the user and not writable by others. Another local user can create it first; `agent unlock` and `agent lock` then fail and name the path.
- Files are `0600`. `native-session.json` is one atomically replaced file containing the ephemeral age key, expiry, base64 age ciphertext, and the store it belongs to. `session-start` records the unlock time; a clock earlier than it, or a claimed life over 900 seconds, is refused.
- Session runtime is deliberately separate from Go OmaSeal's `omaseal` runtime directory. Blood does not read or write Go agent policy or Go agent session files.
- `agent lock` waits for an unlock already running, deletes session and temporary session files here and in earlier builds' locations, and reports an error if removal fails. Concurrent unlocks converge on one complete session file.
- The session JSON contains the ephemeral key needed to decrypt the identity. Anyone who can read that file can recover the identity, including another process running as the same user. It lives on tmpfs, which can be swapped to disk, so it may be readable from storage afterwards. This is the same local threat model as Go's native session pair; it is not a keychain or presence boundary. There is no relock on screen lock or suspend, an expired file stays until a read or `lock`, and a process with a different view of `/dev/shm` cannot lock sessions it cannot see.
- No keychain, biometric gate, TTY prompt, Go-compatible agent policy mode, separate agent grant file, keep-alive renewal, or sliding expiry.

### CLI (`cli.blood`, built as `blood/cli`)
- `init`, `set`, `get`, `get --version N`, `getver N`, `history`, `del`/`delete`, `purge`.
- `list [service] [--json]`.
- `recipients local`, `recipients list [--json]`; `recipients add`/`rm` fail with an explanation.
- `agent unlock [--passphrase-stdin]`, `agent lock`, `agent status [--json]`.
- Hidden differential test commands: `age-keygen`, `age-encrypt-x25519`, `age-decrypt-x25519`, `age-encrypt-scrypt`, `age-decrypt-scrypt`.
- Errors use `error [code]: message` and exit status 1, including unknown commands and wrong arguments; only running with no command prints usage and exits 2.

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
- No Windows validation and no Linux D-Bus verification. The security checks have not been run on macOS.
- Go `getver` is not a registered command; `get --version N` is the supported Go equivalent. Blood supports both.

The branch therefore provides a tested cryptographic/store/CLI/session slice, not a feature-complete OmaSeal rewrite. It must not replace the Go implementation or ship to users without an independent security review, remaining feature work, and release sign-off.

## Validation evidence

The transcripts, session description and benchmark below record the original macOS run. Recipient changes were later removed and sessions moved to Linux tmpfs, so they no longer describe those two areas; current evidence is the CI `blood` job.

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

Fair run: `RUNS=12 WARMUP=3 ./scripts/bench.sh`. All fixtures, keys, passphrases, and stores were ephemeral and isolated under a temporary directory. Results are CLI wall-clock times in milliseconds on the host above; they measure process-level behavior, not library-only cryptography.

Two fairness bugs in the earlier benchmark are fixed in this branch. The hidden Blood age commands wrote outputs durably through `std.sys.Fs.write` (file and directory fsync), while the Go age harness used plain `os.WriteFile`; ephemeral Blood outputs now use non-durable atomic writes. Blood age decryption also preallocated only zero capacity and repeatedly reallocated; it now reserves the ciphertext payload length. The older 8-run table (Blood 2-3x slower on age) was dominated by those two artifacts and is obsolete.

The host was busy during the fair run (1-minute load average around 34 from unrelated system indexing), so treat small deltas as noise. A later rerun that added Go cold/unlock/status cases was discarded: host load produced impossible sub-millisecond timings. Those extra benchmark cases remain in the script but are not reported here.

| Case | Runs | Mean ms | Median ms | Min ms | Max ms | Stddev ms | Peak RSS MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| age-x25519-encrypt-1MiB-go | 12 | 5.82 | 5.39 | 4.34 | 8.77 | 1.36 | 6.7 |
| age-x25519-encrypt-1MiB-blood | 12 | 5.07 | 4.53 | 3.75 | 8.26 | 1.43 | 5.5 |
| age-x25519-decrypt-1MiB-go | 12 | 6.44 | 6.10 | 5.33 | 8.07 | 0.96 | 10.5 |
| age-x25519-decrypt-1MiB-blood | 12 | 5.00 | 5.07 | 3.75 | 7.24 | 1.04 | 4.4 |
| age-scrypt10-encrypt-64KiB-go | 12 | 5.25 | 4.95 | 4.64 | 6.63 | 0.70 | 6.8 |
| age-scrypt10-encrypt-64KiB-blood | 12 | 5.91 | 5.31 | 4.81 | 9.62 | 1.37 | 3.6 |
| age-scrypt10-decrypt-64KiB-go | 12 | 7.46 | 6.88 | 4.81 | 12.88 | 2.26 | 6.8 |
| age-scrypt10-decrypt-64KiB-blood | 12 | 6.31 | 6.33 | 4.42 | 8.89 | 1.42 | 3.4 |
| age-scrypt15-encrypt-0B-go | 12 | 67.27 | 67.03 | 64.87 | 71.52 | 2.25 | 38.1 |
| age-scrypt15-encrypt-0B-blood | 12 | 62.40 | 62.04 | 59.81 | 66.54 | 2.14 | 34.3 |
| age-scrypt15-decrypt-0B-go | 12 | 64.26 | 63.71 | 61.49 | 67.85 | 2.14 | 38.2 |
| age-scrypt15-decrypt-0B-blood | 12 | 63.04 | 62.31 | 60.32 | 66.77 | 2.22 | 34.3 |
| store-set-go | 12 | 15.97 | 15.98 | 14.23 | 17.86 | 1.26 | 14.6 |
| store-set-blood | 12 | 15.54 | 15.47 | 12.72 | 19.65 | 1.96 | 7.2 |
| store-get-go | 12 | 15.65 | 8.84 | 7.79 | 50.12 | 15.17 | 14.7 |
| store-get-blood | 12 | 5.48 | 4.95 | 4.20 | 9.11 | 1.47 | 7.2 |
| store-get-blood-cold | 12 | 487.57 | 486.31 | 480.84 | 497.70 | 4.61 | 258.4 |
| agent-unlock-blood | 12 | 521.46 | 513.07 | 501.68 | 593.57 | 26.32 | 258.4 |
| agent-status-blood | 12 | 5.35 | 5.02 | 3.09 | 11.00 | 2.18 | 7.2 |
| store-list-json-go | 12 | 10.75 | 9.98 | 9.26 | 15.43 | 1.88 | 14.7 |
| store-list-json-blood | 12 | 2.85 | 2.87 | 0.71 | 5.78 | 1.46 | 7.2 |
| store-history-go | 12 | 7.36 | 6.80 | 5.78 | 10.27 | 1.61 | 14.4 |
| store-history-blood | 12 | 5.48 | 4.10 | 3.19 | 11.96 | 3.05 | 7.2 |

Binary sizes: Blood CLI 783,248 bytes; Go CLI 19,489,378 bytes; Go age parity tool 3,962,914 bytes.

Interpretation and limits:

- On this run Blood had lower medians in every shared case except `age-scrypt10-encrypt-64KiB` (5.31 ms versus 4.95 ms). That 7% gap is within busy-host noise, so it is not proof Blood loses there either. Do not claim every metric is a verified win.
- Both age implementations use identical fixtures and algorithms at CLI level. Blood's `std.crypto` already uses SIMD ChaCha20-Poly1305 and constant-time X25519; process startup and host scheduling dominate the sub-10 ms cases.
- `store-set-*` is roughly tied. `store-get-*` warm rows both use an active unlocked session; Blood 4.95 ms versus Go 8.84 ms median, though Go had one 50 ms outlier. Treat small differences as startup noise.
- `store-get-blood-cold` locks before each run and decrypts with `OMASEAL_PASSPHRASE` directly; it pays scrypt logN 18 identity unwrap plus envelope decrypt: 486.31 ms median. `agent-unlock-blood` pays the same KDF and seeds the session: 513.07 ms median. Go requires an explicit unlock plus get for its equivalent flow, so only the later discarded run exercised that comparison.
- `store-list-*` and `store-history-*` are metadata operations and do not unwrap the identity.
- Hyperfine warns that some runs are under 5 ms, where shell and process startup noise dominates. Do not over-read small differences.
- Build outputs are compiler-cache dependent; benchmark numbers are not a clean-room comparison.
- Re-run with `RUNS=12 WARMUP=3 ./scripts/bench.sh`, on Linux only: it times agent sessions, which need tmpfs. The figures above are from the earlier macOS run and cannot be reproduced there now. Requirements: Linux with `unshare` and `setpriv` (util-linux) and unprivileged user namespaces, a checkout outside `/tmp`, Blood 0.0.23, Go 1.25+ (tested 1.27.4), `python3`, `hyperfine`, and access to the Go module cache/network for first-time Go downloads.

## Follow-up risks

1. Independent cryptographic review is mandatory before any production use. `std.crypto` itself is documented by Blood as pre-alpha/unaudited.
2. Harden the session design: add keychain or presence-gated unlock, and decide whether to support Go agent policy, separate agent grants, keep-alive renewal, and sliding expiry. The current session JSON is same-UID key material, not a security boundary against same-user processes.
3. Expand unit tests for store serialization, escaping, tombstones, purge, recipient edge cases, malformed headers, and session edge cases beyond the current differential coverage.
4. Implement or explicitly decide against the cut feature list, especially transport sync, TTY/keychain unlock, health sweeps, and Hermes packaging.
5. Validate on Windows if cross-platform release is intended.
6. Secrets over 16 MiB are rejected, unlike Go. Secrets that are not valid UTF-8 are rejected, while Go stores them altered.
7. Passphrases and keys are not wiped from memory. The CLI sets `RLIMIT_CORE` to 0, but the process is not marked non-dumpable, and a piped core handler can still record the environment in a crash report (see `README.md`).
