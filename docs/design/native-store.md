# Native Encrypted Store — Design

Status: **spike output (draft)** · plan: `docs/plans/2026-10-03-001-feat-native-backend-spike-plan.md`

## Threat model

The 2026-09-30 incident (`docs/incidents/2026-09-30-login-keyring-silent-rekey.md`)
exposed the load-bearing property of the current backend: gnome-keyring's
symmetric vault couples *unlock* with *write*. A wrong-handed unlock attempt
didn't fail — it **re-keyed the file**, rendering 781 secrets unreadable.
No caller intended a write; the write happened anyway because the backend's
unlock path is a write path.

Two attacker-relevant facts follow:

1. **A failed authentication can mutate the vault.** Any process that can
   reach Secret Service can attempt an unlock; if the attempt re-keys,
   the attacker destroys availability without ever reading a secret.
2. **Every gate lives in same-uid files** (manifest, agent.json, session).
   A shell-capable same-uid process can call Secret Service directly —
   the gates govern only processes that choose to use OmaSeal's
   interfaces (the confinement track's documented limit).

The second fact bounds what any in-process fix can claim; the first is
the one a new backend can actually eliminate.

## The asymmetric property

Both findings point at one structural answer, already proven by two
independent prior-art projects (`arenzana/arca`, `qntx/ks` — both
age-based, agent-facing secret stores):

> **Encrypt = public key (always available). Decrypt = private key
> (passphrase-gated, read-only).**

With an age/X25519 identity:

- `Set` encrypts to the recipient public key — it works while the store
  is "locked" and never touches the identity file.
- `Get` needs the private key — which lives argon2id-wrapped on disk and
  only ever enters memory after a successful passphrase check.
- A wrong passphrase is a **failed read**. There is no code path from
  "unlock attempt" to "write the vault" — the re-key incident is
  impossible by construction, not by discipline.

This is the single property the spike exists to prove and preserve.

## Store format decision

Three candidates evaluated:

| Model | Winner? | Why |
|---|---|---|
| Per-value ciphertext + cleartext metadata in one JSON doc (arca) | **yes** | Matches gnome-keyring `List` semantics exactly; one atomic file to flock; metadata queryable without unlocking — same exposure as today's unlocked `login` collection |
| One file per secret (ks) | no | N files to lock/rotate; `List` becomes directory scan; no win over the doc model for our access pattern |
| Fully-encrypted single doc | no | Every `List` needs the key — breaks unlocked-vs-locked parity and adds an index-sync problem for no threat-model gain (the attacker is same-uid, not disk-read) |

**Decision: arca-style.** One store document; `service`/`account` names
cleartext; each value an age ciphertext bound to its `service/account`
path (envelope tamper-evidence — a value relocated or swapped under a
different name fails decrypt).

**On-disk format.** Format 1 is `{"items":{"svc/acct":{ct,created,updated}}}`.
Format 2 (current write path) is
`{"format":2,"items":[{"key":"svc/acct","ct":...,"versions":[...],"tomb":...}]}`.
A new engine still reads format 1 and rewrites as format 2 on the next
write. An older engine cannot unmarshal format 2: `items` is an array,
which fails `encoding/json` into the old `map[string]nativeItem` field,
and the old write path returns without touching the file. That fail-closed
behavior is required — a format-1 document with extra `versions`/`tomb`
fields would be rewritten by an old binary, dropping history and reviving
tombstoned items (their `ct` remains). A replica must run an engine at
least as new as the writer.

## Invariants (the contract U2 must prove)

- **I1 — write-while-locked:** `Set` succeeds with no unlocked identity
  (public-key path only).
- **I2 — bad-unlock-never-writes:** `Get` with a wrong passphrase returns
  an error; store file and identity file bytes are bit-identical before
  and after the attempt.
- **I3 — atomic writes:** a crash between temp-write and rename leaves
  the store coherent (all-or-nothing).
- **I4 — serialized writers:** N concurrent `Set` processes produce no
  torn writes and no lost values (flock — the audit-log chain lesson).
- **I5 — envelope tamper-evidence:** a ciphertext relocated under a
  different `service/account` fails decryption.
- **I6 — rotation without re-encryption:** re-wrapping the identity
  (passphrase change) leaves every stored value decryptable — the values
  were encrypted to the *public* key, which doesn't change.

## Crypto stack

- `filippo.io/age` v1.3.2 — X25519 recipients, argon2id-wrapped
  `X25519Identity` via `age.NewScryptIdentity`/`Encrypt`'s scrypt
  recipient for the identity file itself.
- Passphrase wraps the **identity**, never the values — rotation is a
  re-wrap, not a vault rewrite (I6).
- No cgo, no daemon, auditable single-file format, plugin architecture
  that accepts future hardware identities (`age-plugin-se` on macOS;
  SEP on Asahi is out of scope — no userspace path).

## Backend seam (U3)

The seam already exists and predates this design: `engine/keyring.go`
declares `storeGet`/`storeSet`/`storeDelete` as package vars (tests
swap them for an in-memory store — go-keyring's `MockInit` can't
intercept the direct D-Bus calls). The native backend slots behind the
same vars plus `List`; consumers in `ipc.go`, `mcp.go`, `providers.go`,
`run.go`, `sudo.go`, `keyringmigrate.go` never learn which backend
answered.

### Call-surface map

| Consumer | Calls | Backend sees |
|---|---|---|
| `ipc.go` | `storeGet`, `storeSet`, `storeDelete` | value ops only |
| `mcp.go` | `storeGet`, `storeSet`, `storeDelete` | value ops only |
| `providers.go` | `storeGet`, `storeSet` | value ops only |
| `run.go` | `storeGet` (+`bindings.Set` env, not store) | value ops only |
| `main.go` | `handleSet/Get/Delete/List` → `keyring.*` | value ops + `List(service)` |
| `keyringmigrate.go` | `svc.Unlock`, `keyring.*` | migration source/sink |
| `agent.go` | `svc.Unlock` (presence/session) | unlock semantics |

### Proposed interface (sketch)

```go
type Store interface {
    Get(service, account string) (string, error) // locked → ErrLocked
    Set(service, account, secret string) error   // works while locked
    Delete(service, account string) error        // works while locked
    List(service string) ([]Item, error)         // cleartext names
    Unlock() error                               // presence-gated wrap
    Lock() error                                 // wipe identity
    Locked() bool                                // session state
}
```

`keyring.go`'s swap vars become the dispatch point: `storeGet =
currentStore.Get`, etc., where `currentStore` is chosen once at init
from config (`backend: secretservice | native`, default
`secretservice` — existing installs unchanged). `Unlock` semantics
differ deliberately: Secret Service unlocks a *collection* (daemon-held
session); native unwraps an *identity* into the calling process's
memory. Both map to "locked → presence gate → unlocked" at the call
surface.

`List(service)` on the native store returns cleartext `service/account`
names with `external: false` provenance — the same exposure shape as
the unlocked `login` collection today. Usage analytics, access-log
lines, and the `owned` flag are backend-agnostic (they wrap the store
calls, not the store itself).

## Unlock model + memory hygiene (U4)

Session semantics today are the daemon's: gnome-keyring holds the
unlocked collection; `omaseal` processes share it. The native store has
no daemon — the unwrapped X25519 identity lives in whichever process
unlocked it, so "unlocked" becomes per-process state unless a shared
holder exists. Options:

| Model | What it means | Cost |
|---|---|---|
| Per-invocation unwrap | each `omaseal get` re-derives (argon2id ~0.5s) or prompts | simplest; argon2id latency every call, or a prompt every call — bad agent UX |
| In-memory identity + `agent unlock` TTL | the `agent.json` session model already exists: one unlock, TTL'd; the unwrapped key lives in the *calling* process, not a daemon | matches today's UX; same-uid can read /proc or wait — the confinement limit, honestly stated |
| Long-lived omaseal daemon holding the key | daemon = different trust domain only if different uid (see U5); same-uid daemon adds a process without adding a boundary | only interesting under the U5 helper model |

**Recommendation: in-memory identity + `agent unlock` TTL** — it
reuses the presence-gate and session machinery already shipped (fprintd
→ GUI confirm → deny), keeps `Get` fast after one unlock, and keeps the
key out of any shared file. `Lock` = wipe the identity slice; process
exit = automatic.

**Memory hygiene (R8), honest limits:** Go's GC copies strings; the
unwrapped identity must live as a `[]byte` wiped on `Lock` (plus
`runtime.KeepAlive` discipline), never converted to `string`.
`PR_SET_DUMPABLE` on the CLI prevents core-dump leakage (already a
postmortem follow-up). `mlock` is aspirational — Go doesn't guarantee
it, and the identity passing through `io.ReadAll` makes perfect
hygiene impossible; document it as "wipe on lock, dumpable=0, best
effort," not "guaranteed."

## Confinement options (U5)

The pentest finding stands regardless of backend: same-uid processes
can read the state dir and call the store directly. Three
architectures priced:

| Option | Same-uid attacker can… | Build cost | Confinement gain |
|---|---|---|---|
| **A. In-process store (recommended baseline)** | read `identity.age` (still argon2id-locked — offline brute force only), read store.json ciphertext, watch `omaseal.log` | the spike's PoC, essentially | **marginal** — values can't be read without the passphrase; the unlocked-in-memory window is the exposure |
| **B. Different-uid helper daemon** | see ciphertext + names only; identity file owned by `omaseal-d` uid, never readable by the agent uid | new daemon, unix socket, peer-cred check, presence gate in daemon | **real** — agents get decrypt-*service*, never key material; the only option that closes the same-uid read gap |
| **C. Polkit-brokered unlock on A** | same as A, but unlock needs a polkit action | polkit action file + helper | unlock-time auditability only; the key still lands in same-uid memory after |

**Recommendation: A now, B as the v1.0 confinement track.** A alone
removes the re-key incident and shrinks the exposure to the
unlocked-window — the actual attack requires an *unlocked* session or a
passphrase crack, not a file copy. B is the only option that changes
the same-uid answer materially (macOS-Keychain-style per-app ACLs), and
it costs a daemon, a socket protocol, and a migration story — a plan of
its own. C buys ceremony, not boundary.

## Proven invariants (U2, PoC at `spike/native-store/`)

All six invariants verified empirically (age v1.3.2, 7/7 tests green):

- **I1** `Set` while locked — works; `Get` while locked → `ErrLocked`
- **I2** 5 wrong-passphrase `Unlock` attempts — zero file mutations
  (all files bit-identical before/after, verified by hash)
- **I3** Simulated crash (orphaned `.tmp`) — store reads coherent prior state
- **I4** 40 concurrent writers — zero lost writes (flock serialization)
- **I5** Ciphertext relocated under a forged name → `ErrTamper`
- **I6** Identity re-wrap (passphrase rotation) — all values still
  decrypt; store file untouched (values never re-encrypt)

## Decision (U6)

**Go — native backend is viable, and the architecture is confirmed
before a line of production code shipped.**

The asymmetric bet held under test: `Set` never touches key material
(proven — I1), a wrong passphrase is a failed read and nothing else
(proven — I2, the invariant the Sept-30 incident violated), and the
seam costs nearly nothing because `storeGet`/`storeSet`/`storeDelete`
were already swap vars for tests (I4 proves the file layer can back
them).

**What this greenlights:** backend abstraction + native encrypted
backend as an opt-in `backend: native` config — a v0.7.0/v0.8.0 build
target, gated on the same `agent unlock` presence machinery. Secret
Service stays the default; existing installs and every consumer that
reads `login` directly (seahorse, keytar, `omarchy-secrets-*`) are
untouched.

**What it doesn't:** replacing gnome-keyring wholesale (interoperating
consumers exist), the different-uid helper daemon (the only real
confinement — priced above, its own plan), or hardware binding (SEP on
Asahi has no userspace path; `age`'s plugin architecture keeps
`age-plugin-se` as the macOS future without committing).

**First follow-up tickets:** Store interface extraction behind the
swap vars → `backend:` config key → native backend implementing the
proven file format → migration path (Secret Service → native, the
inverse of `keyring migrate` that already exists).

## Multi-recipient and read-only replica (2026-11-12)

Plan: `docs/plans/2026-11-12-001-feat-native-multi-recipient-replica-plan.md`.

A second machine (an always-on replica that stays up when the laptop is offline)
cannot decrypt a copy of `store.json` if every value is encrypted only to
the laptop's identity. age already supports N X25519 recipients per
ciphertext; this unit turns that on.

- **Encryption set.** `Set` and rotation encrypt to `identity.pub` plus
  every entry in the committed snapshot
  `$XDG_STATE_HOME/omaseal/native/recipients.json`. The user-facing list
  lives in `config.json` (`recipients: [{name, pubkey}]`) and is written
  to match after a gated add or remove. A config-only edit is **not**
  honored — that is the integrity property: unsanctioned widening of the
  encryption set requires writing the committed snapshot, which the
  official path only does after the presence gate and a full re-encrypt.
  Honest same-uid limit: a process that can write both the snapshot and
  `store.json` can still plant a key; that is the confinement track's
  documented bound. The official path is gated and hash-chain audit-logged
  (`op=recipients-add` / `op=recipients-remove`).
- **Rotation.** `omaseal recipients add <age1…> --name <name>` and
  `recipients rm` decrypt every item (needs the identity) and re-encrypt
  to the new set, under the store flock. A decrypt failure aborts with
  both files unchanged. The passphrase-wrapped `identity.age` is never
  touched (I6 still holds). The local identity cannot be removed.
  The gate is `requirePresenceStrict` — `allow_ungated` does not bypass
  it, because adding a recipient is a weakening change.
- **Replica.** `"replica": true` in `config.json`, or env
  `OMASEAL_REPLICA=1` (`true`/`yes`/`on`). Either is sufficient. `Set`,
  `Delete`, `migrateSet`, `import`, `migrate`, and recipient rotation
  refuse with `code=replica_readonly`. `Get`, `List`, unlock, and
  first-run identity init still work — the replica generates its own
  `identity.age`.
- **Sync contract.** Copy only `store.json` (laptop → replica). Do not copy
  `identity.age`, `identity.pub`, `store.lock`, or the tmpfs session
  files. The replica prints its public key with `omaseal recipients local`;
  the laptop adds it and rotates. The replica unlocks with its own
  passphrase. The replica engine must be able to read the store format
  the laptop writes; an older binary fails closed on format 2 (it will
  not serve or rewrite the file).

I1 (Set while locked) still holds: additional recipients are public
keys. I2–I5 are unchanged. I6 is unchanged for passphrase rotation;
recipient add/remove is a different operation that *does* re-encrypt
values, by design.

## macOS Keychain identity (2026-11-13)

Plan: `docs/plans/2026-11-13-001-feat-macos-keychain-backend-plan.md`.

`{"backend": "keychain"}` is an **opt-in** native-store variant, never
the default (on macOS the default is still `native`; on Linux it stays
`secretservice`). Items, recipients, and the flock stay in `store.json`
as before. The login Keychain holds only the passphrase-wrapped age
identity — the same scrypt-wrapped blob that `identity.age` holds — so
unlock, the tmpfs session, and I1–I6 are unchanged. Keychain is a
better at-rest location, not a replacement for the passphrase.

If Keychain has no item and `identity.age` exists, the first Read
promotes the file into Keychain and leaves the file in place. Writes
go to Keychain only.

## Windows Credential Manager identity (2026-11-14)

The same opt-in shape on Windows (`backend: "keychain"`, never the
default). go-keyring talks to Windows Credential Manager through
win32 CredWrite/CredRead with no CGO, so cross-compilation from Linux
still works. Credential Manager entries are per-user and DPAPI-protected
at rest: unreadable to other local users, no passphrase to type.

One honest difference from macOS: Credential Manager does not gate
reads on Windows Hello the way the Keychain can on Touch ID. The
protection here is per-user-at-rest, not per-use — the same trust
level as the file holder minus the passphrase prompt. A Hello-gated
variant can layer on later without changing the `identityHolder`
seam. Replica mode ignores a Keychain config exactly as on macOS.

Replica mode (`"replica": true` or `OMASEAL_REPLICA=1`) always uses the
native file store and ignores a Keychain config. The replica syncs
`store.json` and keeps its own `identity.age`. Putting secret items in
Keychain is out of scope: it would break that sync contract, and
go-keyring has no List API.

## Unlock window, hard cap, and one lock (2026-11-25)

The native tmpfs session (`native-session.{age,json}`) and the agent session
(`$XDG_RUNTIME_DIR/omaseal/session`) used to expire on different clocks (a
fixed 15 minutes versus `session_minutes`), so agents could hold an active
session against a locked store, and `agent lock` left the store readable.
They are now one window.

**One window.** Every unlock path computes the expiry once
(`unlockExpiryAt`: now + `session_minutes`, 15 minutes if unset) and hands
the same instant to both sessions: the `ensureIdentity` prompt,
`agent unlock` (presence plus prompt, and `--passphrase-stdin`), and the
provider daemon's prompt unlock (it seeds the shared tmpfs native session and,
in ask mode, the agent session). An unlock is
a fresh presence proof, so it replaces any older agent session, even a longer
one.

**Keep-alive and the hard cap.** With `keep_alive`, an authorized agent call
slides both expiries to now + `session_minutes`, but never past
`unlock start + max_unlock_hours`. The start is recorded in
`$XDG_RUNTIME_DIR/omaseal/session-start` (unix seconds, 0600, non-secret) when
an unlock mints a session. `max_unlock_hours` in `agent.json` accepts 1..24;
absent or invalid means 16. Renewal rewrites `native-session.json`
atomically with the same key. It only touches a native session that exists and
is unexpired, never creates or revives one, and never shortens one. A session
with no start record (minted before this change) is not renewed at all, so it
ends at its existing expiry.

**One lock.** `omaseal agent lock` and the logind suspend/session-lock relock
(`svclock.go`) wipe everything: the in-memory identity, the native session
pair, the agent session, `session-start`, and (for the daemon) the
`unlock-epoch` marker. Both succeed when files are already gone. A long-lived
process (MCP server, provider daemon) that holds the identity from a tmpfs
session re-checks the session file on each access (`ensureIdentity`) and drops
the identity when the file is gone or expired. The daemon's prompt unlock is
session-backed like the CLI paths, so the same session files govern it; the
legacy `unlock-epoch` marker is no longer written and is only removed on lock.

**Audit.** Every logged secret read carries `caller=cli|mcp|ipc`, for example
`access svc/acct caller=mcp`. The caller tag sits before the chain hash;
`omaseal stats` ignores it.

## Lock-on-lock watcher and locked-hit notify (2026-11-29)

Plan: `docs/plans/2026-11-29-001-feat-lock-on-lock-watch-plan.md`.

`omaseal agent watch` is a long-running supervisor that drops all
sessions when the machine locks or sleeps — the same wipe as
`agent lock`. Linux subscribes to logind `PrepareForSleep` and the
session `Lock` signal with the same delay-inhibitor pattern the provider
daemon uses (`svclock.go`) — signals are pinned to logind's resolved
unique bus owner, and `Lock` matches every session path when the watcher
itself has no logind session (the shipped user unit never does);
macOS execs `omaseal-presence --watch`, which streams
`lock`/`unlock`/`sleep` lines from DistributedNotificationCenter and
IOKit power notifications, holding the sleep acknowledgment ~2s so the
wipe lands before suspend. Screen lockers that bypass logind (e.g.
hyprlock without `loginctl lock-session`) emit no `Lock` signal —
suspend coverage still applies. A platform with no mechanism exits 2 —
the systemd unit's `RestartPreventExitStatus=2` and launchd's
crashed-only KeepAlive leave it failed rather than respawn-looping, and
the session timer remains the boundary, which is intended. Shipped
units: `contrib/systemd/omaseal-lockwatch.service` (user unit) and
`contrib/launchd/com.duketopceo.omaseal-lockwatch.plist`.

`notify_locked_cmd` in `config.json` names a shell command run (via
`/bin/sh -c` on a minimal env, 5s bound) whenever the engine raises a
`locked` or `agent_locked` error — e.g. an ntfy publish that pings you
to unlock. Fires are debounced through
`~/.local/state/omaseal/notify-lock.json` at `notify_cooldown_minutes`
(default 15), stamped before the command runs so the window covers the
command's own execution; `OMASEAL_NOTIFY_INFLIGHT` in the child env
blocks recursive notifies if the command itself hits a locked error.
Plaintext, non-secret by design — the store is locked when it fires.
Empty/unset disables the hook entirely; failures are logged and never
surface to the caller.

## One unlock, unreachable sessions, and screen-lock opt-out (2026-11-29)

Plan: `docs/plans/2026-11-29-2023-fix-one-unlock-plan.md`.

One passphrase unlock opens the store and, in ask mode, the agent session
under the single `unlockExpiryAt` expiry. `omaseal agent unlock` (TTY, GUI,
or the panel's `--passphrase-stdin`) now unlocks the native store in open
mode too, where it used to return early and leave the store locked. On
backend `secretservice` it also unlocks the login collection; a failure
there is a warning. Lock mode still refuses before any prompt, and no MCP
tool takes or triggers a passphrase.

At startup the engine fills a missing `XDG_RUNTIME_DIR` with
`/run/user/<uid>` and a missing `DBUS_SESSION_BUS_ADDRESS` with
`unix:path=$XDG_RUNTIME_DIR/bus`, only when each path exists, is owned by
the current user, is not a symlink, and (for the directory) is not group-
or world-writable. A set variable is never overwritten. When logind is
present but no usable runtime dir can be found, the locked native read,
the ask-mode agent gate, and the manifest-ASK gate return
`session_unreachable` instead of `locked` / `agent_unauthorized`: the store
may be unlocked in the desktop session, and asking the owner to unlock
again would misdirect them. A Secret Service connect failure with no
reachable bus returns the same code. `notify_locked_cmd` does not fire for
it. `omaseal doctor` reports where the runtime dir and bus came from
(`env`, `login-session fallback`, `unreachable`, `not applicable`).

`keep_unlocked_on_screen_lock: true` in `config.json` makes both lock
watchers (`omaseal agent watch` and the provider daemon) skip the relock
on a screen-lock event; sleep and suspend still relock, and the session
timer still applies. Trade-off: a closed or stolen laptop that locks but
does not sleep stays unlocked until the session timer ends. Default off.
