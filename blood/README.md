# OmaSeal in Blood

Pre-alpha Blood rewrite of OmaSeal's age core and native store CLI.
**Unaudited. Not for production. Not released. Do not merge this branch to `main` without explicit release approval.**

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
RUNS=8 WARMUP=2 ./scripts/bench.sh
```

The built CLI is `blood/cli` and is gitignored.

## State and session

Native store state lives under `$XDG_STATE_HOME/omaseal/native` (default `~/.local/state/omaseal/native`). `OMASEAL_PASSPHRASE` decrypts the identity in memory and does not create a session.

Only an explicit unlock mints a session:

```bash
omaseal-blood agent unlock --passphrase-stdin
omaseal-blood agent status --json
omaseal-blood get <service> <account>
omaseal-blood agent lock
```

Sessions last 900 seconds. The runtime directory is `$XDG_RUNTIME_DIR/omaseal-blood`; fallbacks are `$TMPDIR/omaseal-blood-<uid>` and `$HOME/.run/omaseal-blood`. It is deliberately separate from Go OmaSeal's runtime directory.

`native-session.json` is a single atomic `0600` file containing the ephemeral age key, expiry, and base64 ciphertext. `session-start` records the unlock time. The runtime directory is `0700`. Expired sessions are cleaned up; corrupt sessions are ignored. `agent lock` removes the session files and fails if removal fails.

The session file is same-UID key material. It is not a keychain, biometric gate, or security boundary against processes running as the same user. There is no interactive TTY prompt, Go-compatible agent policy mode, separate agent grant file, keep-alive renewal, or sliding expiry.
