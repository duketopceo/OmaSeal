# OmaSeal in Blood

Pre-alpha Blood rewrite of OmaSeal's age core and native store CLI.
**Unaudited. Not for production. Not released.** The owner approved merging this code to `main` after testing. That approval does not cover tagging or publishing a release.

See [PARITY-STATUS.md](PARITY-STATUS.md) for implemented scope, known gaps, validation evidence, benchmark results, and risks.

## Requirements

- Blood compiler 0.0.23 at `~/.blood/bin/blood` (or `BLOOD_BIN`).
- Go 1.25+ for the differential tools.
- Python 3 and hyperfine for the benchmark.

## Local commands

```bash
cd blood
"$HOME/.blood/bin/blood" check
"$HOME/.blood/bin/blood" test
"$HOME/.blood/bin/blood" build
./scripts/parity.sh
./scripts/security.sh
RUNS=8 WARMUP=2 ./scripts/bench.sh
```

The built CLI is `blood/cli` and is gitignored.

## State and session

Native store state lives under `$XDG_STATE_HOME/omaseal/native` (default `~/.local/state/omaseal/native`). `OMASEAL_PASSPHRASE` decrypts the identity in memory and does not create a session.

Only an explicit unlock mints a session:

```bash
./cli agent unlock --passphrase-stdin
./cli agent status --json
./cli get <service> <account>
./cli agent lock
```

Sessions last 900 seconds. The runtime directory is `$XDG_RUNTIME_DIR/omaseal-blood`; fallbacks are `$TMPDIR/omaseal-blood-<uid>` and `$HOME/.run/omaseal-blood`. It is deliberately separate from Go OmaSeal's runtime directory.

`native-session.json` is a single atomic `0600` file containing the ephemeral age key, expiry, and base64 ciphertext. `session-start` records the unlock time. The runtime directory is `0700`. Expired sessions are cleaned up; corrupt sessions, and sessions claiming to expire more than 900 seconds ahead, are ignored. A runtime directory that is a symlink or owned by another user is refused. `agent lock` removes the session files and fails if removal fails.

The store refuses to guess about damaged input: a `store.json` that is not an object or repeats a key, a missing `identity.age` next to existing data, and an unreadable or malformed `config.json` (treated as a replica) all stop writes.

New secrets are encrypted to `identity.pub` and `recipients.json` without authentication, as in Go OmaSeal: anyone who can write the native store directory can redirect them.

The session file is same-UID key material. It is not a keychain, biometric gate, or security boundary against processes running as the same user. There is no interactive TTY prompt, Go-compatible agent policy mode, separate agent grant file, keep-alive renewal, or sliding expiry.
