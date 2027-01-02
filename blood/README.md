# OmaSeal in Blood

Pre-alpha Blood rewrite of OmaSeal's age core and native store CLI.
**Unaudited. Not for production. Not released.** The owner approved merging this code to `main` after testing. That approval does not cover tagging or publishing a release.

See [PARITY-STATUS.md](PARITY-STATUS.md) for implemented scope, known gaps, validation evidence, benchmark results, and risks.

## Requirements

- Blood compiler 0.0.23 at `~/.blood/bin/blood` (or `BLOOD_BIN`).
- Go 1.25+ for the differential tools.
- `strace` for `security.sh`.
- Python 3 for the parity script; hyperfine for the benchmark.
- On Linux, `unshare` and `setpriv` (util-linux) and unprivileged user namespaces: the harnesses run in a private mount namespace so they cannot touch a real session.

## Local commands

```bash
cd blood
"$HOME/.blood/bin/blood" check
"$HOME/.blood/bin/blood" test
"$HOME/.blood/bin/blood" build
./scripts/parity.sh
./scripts/security.sh   # Linux only
RUNS=8 WARMUP=2 ./scripts/bench.sh   # Linux only
```

`bench.sh` needs Linux because it times `agent unlock` and warm-session reads, and sessions need tmpfs. It needs:

- `unshare` and `setpriv` (util-linux), unprivileged user namespaces, and a checkout outside `/tmp`.
- Blood 0.0.23 (`~/.blood/bin/blood` or `BLOOD_BIN`) and Go 1.25+ (`go` on `PATH` or `GO_BIN`), with the Go module cache or network access for the first build.
- `python3` and `hyperfine`.

The built CLI is `blood/cli` and is gitignored.

`get` and `list` accept `--` to end the options, which is how to name a service that starts with `-`: `omaseal-blood get --version 2 -- --version acct`, `omaseal-blood list -- -svc`. Only the first `--` is the marker, so a service called `--` is `get -- -- acct` or `get omaseal://--/acct`. Other commands take their service and account as written.

## State and session

Native store state lives under `$XDG_STATE_HOME/omaseal/native` (default `~/.local/state/omaseal/native`). `OMASEAL_PASSPHRASE` decrypts the identity in memory and does not create a session.

Only an explicit unlock mints a session:

```bash
./cli agent unlock --passphrase-stdin
./cli agent status --json
./cli get <service> <account>
./cli agent lock
```

A session belongs to the store it was unlocked for. The store is the native directory itself (its device and inode) together with a digest of `identity.age`:

- A symlink or another spelling of `XDG_STATE_HOME` that reaches the same directory is the same store.
- A copy at another path is another store, even with the same identity. So is a different directory or a different `identity.age` put at the same path, including after a restore or an identity change.
- For any other store, `get` and `get --version` ignore the session and use `OMASEAL_PASSPHRASE`, and `agent status` reports no session. The session is left in place until it expires, and writes never use it.
- There is one session per user: `agent unlock` for a second store replaces the first, and `agent lock` removes it whichever store is configured.
- A session written by an earlier build names no store, so it is ignored. Unlock again.

The check stops one store's session being used for another by mistake. It is not a defence against someone who can edit the session file or the store.

Sessions last 900 seconds and need Linux. The session directory is always `/dev/shm/omaseal-blood-<uid>`. It comes from the user id, not from `XDG_RUNTIME_DIR`, `TMPDIR` or whether `/run/user/<uid>` exists, so every unlock and lock share one lock file and `agent lock` reaches the session from any shell, cron job or sandbox that sees the same filesystem. It is separate from Go OmaSeal's runtime directory. No session is created or read outside tmpfs or ramfs, so there are no agent sessions on macOS.

`native-session.json` is a `0600` file containing the ephemeral age key, expiry, base64 ciphertext, and the store it belongs to; `session-start` records the unlock time. A session is refused if the clock is earlier than that start, or if it claims more than 900 seconds of life. A runtime directory that is a symlink, is owned by another user, or is writable by group or others is refused. `agent lock` waits for an unlock already running, removes session and temporary session files here and in the locations earlier builds used, and fails if removal fails.

What this does not cover:

- There is no relock on screen lock, suspend or logout.
- An expired session file stays until a `get`, `agent status` or `agent lock` removes it. It still yields the long-term identity to anyone who can read it.
- Setting the clock back to a time between unlock and expiry revives a session file that is still there.
- A process whose view of `/dev/shm` differs (a container or private mount) cannot lock sessions it cannot see.
- tmpfs can be swapped out.
- `RLIMIT_CORE` 0 is advisory for piped core handlers. A crash can still record the process environment, including `OMASEAL_PASSPHRASE`, in the journal even when no core is stored; `--passphrase-stdin` keeps the passphrase out of the environment.
- `agent lock` waits without limit while another process holds `session.lock` (for example an unlock suspended with Ctrl-Z), and the old session stays readable meanwhile.
- Another local user can create `/dev/shm/omaseal-blood-<uid>` first. `agent unlock` and `agent lock` then both fail, naming that path, and the directory is not used; `OMASEAL_PASSPHRASE` still works. That user or root has to remove it.
- Core dumps are disabled (`RLIMIT_CORE` 0), but keys and passphrases are not wiped from memory and the process can still be inspected by a debugger running as the same user.

Scrypt work factors up to 19 are supported (512 MiB of memory; OmaSeal and `age` write 18). A file asking for more is refused by name before any memory is allocated; open it with the Go tools.

## Recipients

`recipients local` and `recipients list` work. `recipients add` and `recipients rm` are **not supported**: this CLI cannot re-encrypt existing secrets, so removing a key would not revoke its access, and it has no presence check, so any process able to run it could add its own key. Use the Go CLI. Secrets written by this CLI are encrypted to the recipients already listed. If a machine was removed with an earlier build, rotate the secrets it had. An earlier build could also store a recipient in uppercase, which Go cannot load, so its `recipients rm` fails too: edit that entry in `recipients.json` to lowercase by hand first.

The store refuses to guess about damaged input: a `store.json` that is not an object or repeats a key, a missing `identity.age` next to existing data, and an unreadable or malformed `config.json` (treated as a replica) all stop writes.

New secrets are encrypted to `identity.pub` and `recipients.json` without authentication, as in Go OmaSeal: anyone who can write the native store directory can redirect them.

The session file is same-UID key material. It is not a keychain, biometric gate, or security boundary against processes running as the same user. There is no interactive TTY prompt, Go-compatible agent policy mode, separate agent grant file, keep-alive renewal, or sliding expiry.
