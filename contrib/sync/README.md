# OmaSeal replica sync

One-way copy of the native store from the laptop (the only writer) to one
or more read-only replica machines over Tailscale SSH. Pair this with the
multi-recipient and replica mode work in pull request #72, and with the
requirements and plan in pull request #74. Three-device sync (primary + two
replicas) is covered below and in
`docs/plans/2026-11-14-0908-feat-omaseal-three-device-sync-plan.md`.

Sync copies only `store.json`. It never copies `identity.age`,
`identity.pub`, `store.lock`, `recipients.json`, or session files.
Copying a laptop identity onto a replica would collapse the keys into one.

## Native setup (recommended)

The `omaseal features` wrapper installs the embedded script and units and does
the pairing for you. The manual steps below remain as an advanced fallback.

On each replica (Linux or macOS), in a terminal:

```sh
omaseal features enable tailscale-sync --role replica
```

This turns on read-only replica mode, creates the local identity when needed,
and prints the `age1...` public key. Non-interactive runs require an identity
that already exists. It never configures sync triggers or accepts primary hosts.

If this machine is not yet a replica in its config (`OMASEAL_REPLICA` alone does
not count) and its `store.json` holds items, setup
refuses and changes nothing, because the primary's first push would replace
them. Move them to the primary first, or add `--replace-existing-store`: the
store is copied to `store.json.before-replica-<time>` (mode 0600, checked
against the original) and the path is printed. That copy is encrypted to this
machine's identity, so keep `identity.age`.

Before setting up the primary, connect to each replica once with `ssh <host>`
and accept its host key only after checking it against a trusted source:

- OpenSSH: the fingerprint `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`
  prints on the replica.
- [Tailscale SSH](https://tailscale.com/docs/features/tailscale-ssh): it serves
  a host key pair that Tailscale generates, not the `/etc/ssh` one. Tailscale
  distributes the public keys, and `tailscale status --json` on the primary
  lists them for the replica under `sshHostKeys`. Compare the fingerprint `ssh`
  shows with `ssh-keygen -lf <file holding that key line>`. (The field is in
  Tailscale's source; its documentation gives no verification command.)

An existing multiplexed SSH connection (`ControlMaster`) is reused without a
new host key check: the key was accepted under whatever settings opened it.

Setup and sync never accept an unknown key, whatever `ssh_config` says, and
never forward an agent, X11 or ports. `omaseal` must be on the `PATH` of a
non-interactive SSH session on each replica. So a push can lock the store, each
replica also needs `flock` with `-w` (util-linux) or a working `python3`: on a
Mac run `xcode-select --install`; BusyBox's `flock` may lack `-w`.

On the Linux primary (writable native store; `ssh`, `scp`, `python3`,
`systemctl`, and bash 4 on `PATH`):

```sh
omaseal features enable tailscale-sync --role primary --hosts replica-b,replica-c
omaseal features status tailscale-sync
```

`--hosts` is repeatable and accepts comma or space separated hosts. Without it,
an interactive run can list online peers from `tailscale status --json` and ask
you to select them. Discovery never enrolls a host by itself. Before changing
recipients, setup preflights every host over `ssh -o BatchMode=yes` and requires
`omaseal recipients list --json` to report a read-only replica with a distinct
public key. All keys are validated before any presence-gated registration
starts. Existing matching recipients are skipped; conflicting names or keys
fail without replacement. Partial registration failures name the recipients
already added. The preflight prints each replica's full public key, and the
presence prompt repeats it: compare it with `omaseal recipients local` on that
machine.

Primary setup installs the embedded `omaseal-sync` script and systemd user units
(`omaseal-sync.service`, `.path`, `.timer`), passes the hosts and local
`store.json` path, and enables the path and timer. Only `store.json` is copied.
It never copies identities, recipient snapshots, locks, or session files.
macOS is replica-only because the sync script requires bash 4.

`omaseal features status tailscale-sync` reports role, paired hosts, managed
file state, service health where observable, and tool availability. It reads
metadata only. `omaseal features disable tailscale-sync` stops and removes
managed units and the script, clears feature config, and restores the prior
replica flag. Registered recipients stay in place because removal requires a
separate presence-gated re-encryption; disable prints their names and removal
commands.

To drop one replica, re-run primary setup with the remaining hosts, then run
`omaseal recipients rm <name>`. Do it in that order. If a recipient is removed
while its host is still listed and too few recipients remain, sync fails for
every host; otherwise sync carries on and replaces that host's store with one it
cannot read.

Disabling on a replica makes its store writable again, and the primary's
pushes to it are then refused. Drop it on the primary as above. If the machine
was already a replica before this feature was enabled, it stays one and keeps
receiving pushes.

## What a push replaces

- The replica must report replica mode for the store being replaced, checked
  while holding that store's `store.lock` through the backup and replace. Local
  writes and `features disable` take the same lock. A push gives up after 30s if
  the lock stays held. The limit covers the wait only, not the work done under
  the lock.
- Stopping or restarting the sync, or losing the connection, does not cancel an
  install already sent to a replica; it can still finish there. A newer push
  that gets the lock first removes its temporary file, so it then does nothing.
- A push that loses the connection can leave its temporary file
  (`store.json.omaseal-sync.*.tmp`, 0600) beside the store. The next push that
  reaches the replica's lock removes it.
- If a replica's install is killed between putting the new store in place and
  saving the old one, the old one is left as `store.json.prev.new`, and
  `store.json.prev` is a generation older. Copy it elsewhere if you need it: the
  next changed push overwrites it.
- The store it had is kept beside it as `store.json.prev` (0600). Only one
  generation is kept, and it changes only when a push changes the store. It is
  also the way back from an older, non-empty primary store (a restored backup,
  say), which sync cannot tell from a newer one: copy it over `store.json`
  before the next changed push.
- A primary store with no items is refused. If you mean to empty the replicas,
  run `omaseal-sync --allow-empty` (or set `OMASEAL_ALLOW_EMPTY_STORE=1`) with
  the same environment as the service.

## Version compatibility

Since v0.5.0 the engine writes store format 2 (`{"format":2,"items":[...]}`,
with version history and tombstones). An omaseal built before v0.5.0 cannot
read that file, and a replica fails its reads until it is upgraded. Upgrade
every replica to v0.5.0 or newer before the first sync from a v0.5.0
primary. The synced file stays the replica's native `store.json`; sync
copies the bytes unchanged and does not convert formats.

## How the path is resolved

The engine roots the native store at `$XDG_STATE_HOME/omaseal/native`
(`newNativeStore` in `engine/nativestore.go`, via `svcXDGDir` in
`engine/svcfiles.go`). If `XDG_STATE_HOME` is unset, that is
`$HOME/.local/state/omaseal/native`. `omaseal-sync` and
`omaseal-replica-check` use the same rule. Override the local file with
`OMASEAL_STORE` if needed.

## One-time key exchange

Each replica must be able to decrypt a copied `store.json`. That requires
the laptop to encrypt every item to the laptop key **and** every replica
public key before the first sync.

1. On each replica, use a native backend in replica mode
   (`"replica": true` in the OmaSeal config, or `OMASEAL_REPLICA=1`).
   First TTY use (`omaseal get` or `omaseal recipients local`) creates
   this machine's `identity.age` / `identity.pub`.
2. On each replica, print the public key:

   ```sh
   omaseal recipients local
   ```

3. On the laptop, add each key (presence-gated; re-encrypts every item;
   `allow_ungated` does not bypass it). Use a distinct `--name` per device:

   ```sh
   omaseal recipients add age1example-b... --name replica-b
   omaseal recipients add age1example-c... --name replica-c
   ```

4. Confirm `omaseal recipients list` on the laptop shows the laptop key
   plus every replica name. Then enable the units below.

### Three devices (primary + two replicas)

Device count is primary + N sync targets. For two replica hosts, every
ciphertext must have at least three age recipient stanzas before
`omaseal-sync` will copy.

```sh
# On primary after both recipients are added:
omaseal recipients list

# Push to both replicas in one run:
export OMASEAL_REPLICA_HOSTS=replica-b,replica-c
omaseal-sync --dry-run
omaseal-sync
```

`OMASEAL_REPLICA_HOST` (singular) still works for a single replica.
Prefer `OMASEAL_REPLICA_HOSTS` when syncing more than one.

`omaseal-sync` refuses to copy a store whose items do not look
multi-recipient for the host count. It base64-decodes each `ct` and
counts age recipient stanzas (`-> …` lines in the header). Minimum
stanzas = `1 + number of replica hosts`. It does not decrypt. A store with
no live items is refused (see above). If any item has too few stanzas, the
copy is aborted for that run (already updated hosts are left as-is; failed
hosts keep their previous `store.json`). The check, the hash and the transfer
all use one private snapshot of the store; if the store changes during a run,
it is pushed again to the hosts that have not failed, for at most three
rounds. A host that failed is not tried again until the next run, and the run
exits nonzero.

## Laptop setup (push)

1. Install the script somewhere on `PATH`. The systemd unit expects
   `%h/.local/bin/omaseal-sync`:

   ```sh
   mkdir -p ~/.local/bin ~/.config/systemd/user
   install -m 755 contrib/sync/omaseal-sync ~/.local/bin/omaseal-sync
   cp contrib/sync/omaseal-sync.service \
      contrib/sync/omaseal-sync.path \
      contrib/sync/omaseal-sync.timer \
      ~/.config/systemd/user/
   ```

2. SSH to each replica must already work in batch mode over Tailscale
   (no password prompt, host key already in `known_hosts`, and `omaseal` on
   the remote `PATH`). Set `OMASEAL_REPLICA_HOSTS` (or singular
   `OMASEAL_REPLICA_HOST`) — there is no default — in a systemd user
   drop-in, or in `~/.config/environment.d/`:

   ```sh
   export OMASEAL_REPLICA_HOSTS=replica-b,replica-c
   for h in ${OMASEAL_REPLICA_HOSTS//,/ }; do
     ssh -o BatchMode=yes "$h" true
   done
   ```

   The default remote path is the engine path on each host; override
   with `OMASEAL_REPLICA_PATH` only if every replica's state dir shares
   that path. The path must still be a file named `store.json`.

3. If this machine's `XDG_STATE_HOME` is not `$HOME/.local/state`,
   edit the paths in `omaseal-sync.path` before enabling.

4. Enable the path unit and the hourly timer:

   ```sh
   systemctl --user daemon-reload
   systemctl --user enable --now omaseal-sync.path
   systemctl --user enable --now omaseal-sync.timer
   ```

5. A first dry run, then a real push:

   ```sh
   omaseal-sync --dry-run
   omaseal-sync
   ```

## Replica Mac setup (status check)

The launchd agent does not copy the store. It only parses the replica
`store.json` and writes `$XDG_STATE_HOME/omaseal/replica-status.json`
(override with `OMASEAL_REPLICA_STATUS`) for the menu bar app.

1. Install the checker and the agent:

   ```sh
   sudo install -m 755 contrib/sync/omaseal-replica-check /usr/local/bin/omaseal-replica-check
   mkdir -p ~/Library/LaunchAgents
   cp contrib/sync/com.duketopceo.omaseal-replica.plist \
      ~/Library/LaunchAgents/com.duketopceo.omaseal-replica.plist
   launchctl load ~/Library/LaunchAgents/com.duketopceo.omaseal-replica.plist
   ```

2. The agent runs at load and every 15 minutes. A successful status
   file includes `ok`, `last_sync` (mtime of `store.json`, UTC),
   `checked_at`, `checksum`, and `item_count`. It reads store format 1
   and format 2 (written since v0.5.0); `item_count` counts live items as
   `omaseal list` does, so deleted and purged tombstones are excluded. A
   store format newer than the script supports reports `ok: false`. It
   never writes `store.json` or identity files.

3. On the replica Mac, OmaSeal itself must stay in replica mode so a `Set` or
   migrate is refused.

## Rollback

On the laptop:

```sh
systemctl --user disable --now omaseal-sync.path omaseal-sync.timer
# optional: remove the units from ~/.config/systemd/user/ and the script
# from ~/.local/bin
```

On the replica Mac:

```sh
launchctl unload ~/Library/LaunchAgents/com.duketopceo.omaseal-replica.plist
rm -f ~/Library/LaunchAgents/com.duketopceo.omaseal-replica.plist
# optional: remove /usr/local/bin/omaseal-replica-check
```

Stopping sync does not delete the replica's store or its identity. To
drop the replica as a recipient on the laptop (presence-gated, re-encrypts
every item):

```sh
omaseal recipients rm replica-b
omaseal recipients rm replica-c
# or a single-host name from an older setup:
# omaseal recipients rm replica
```

To discard the replica copy only, delete `store.json` on the replica Mac.
Leave `identity.age` and `identity.pub` alone.

## Environment

| Variable | Role |
| --- | --- |
| `OMASEAL_STORE` | Local `store.json` path |
| `OMASEAL_REPLICA_HOSTS` | Comma/whitespace-separated SSH hosts (preferred for ≥2 replicas) |
| `OMASEAL_REPLICA_HOST` | Single SSH host when `HOSTS` is unset |
| `OMASEAL_REPLICA_PATH` | Remote `store.json` path (same on every host) |
| `OMASEAL_REPLICA_STATUS` | Status sidecar path for the checker |
| `OMASEAL_SSH` / `OMASEAL_SCP` | Override `ssh` / `scp` (used by tests) |

## Tests

```sh
bash contrib/sync/omaseal-sync_test.sh
```

The tests use two temp directories and a fake `ssh`/`scp` shim. They
do not touch a live store and must not be pointed at real secrets.
