#!/usr/bin/env bash
# Tests for omaseal-sync and omaseal-replica-check.
# Uses two temp dirs and a fake ssh/scp shim. No live store, no secrets.
set -euo pipefail

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)"
SYNC="$ROOT/contrib/sync/omaseal-sync"
CHECK="$ROOT/contrib/sync/omaseal-replica-check"

if [ ! -x "$SYNC" ] || [ ! -x "$CHECK" ]; then
  echo "test: missing executable scripts under contrib/sync" >&2
  exit 1
fi

failures=0
passes=0

assert() {
  local name="$1"
  shift
  if "$@"; then
    passes=$((passes + 1))
    echo "ok - $name"
  else
    failures=$((failures + 1))
    echo "not ok - $name" >&2
  fi
}

assert_eq() {
  local name="$1" got="$2" want="$3"
  if [ "$got" = "$want" ]; then
    passes=$((passes + 1))
    echo "ok - $name"
  else
    failures=$((failures + 1))
    echo "not ok - $name: got '$got' want '$want'" >&2
  fi
}


no_temp_leftover() {
  local dir="$1"
  local found
  found="$(find "$dir" -maxdepth 1 -name "store.json.omaseal-sync.*.tmp" 2>/dev/null | wc -l | tr -d " ")"
  [ "$found" = "0" ]
}

output_has() {
  printf '%s' "$1" | grep -q "$2"
}

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/omaseal-sync-test.XXXXXX")"
lock_first_pid=""
lock_second_pid=""
cleanup() {
  touch "$tmpdir/lock-release" 2>/dev/null || true
  if [ -n "$lock_first_pid" ]; then kill "$lock_first_pid" 2>/dev/null || true; fi
  if [ -n "$lock_second_pid" ]; then kill "$lock_second_pid" 2>/dev/null || true; fi
  rm -rf "$tmpdir"
}
trap cleanup EXIT

SRC="$tmpdir/src"
DST="$tmpdir/dst"
BIN="$tmpdir/bin"
mkdir -p "$SRC" "$DST" "$BIN"

# Fake ssh/scp: treat the host as this machine and run against real paths
# under DST (the "remote"). Optional SHA256_LIE makes checksum verification
# fail without changing bytes.
cat > "$BIN/ssh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
# Drop ssh options and an optional --, then host, then the remote command.
printf 'ssh %s\n' "$*" >> "${SSH_LOG:-/dev/null}"
if [ -n "${SSH_NOISE:-}" ]; then
  printf 'remote\033]0;owned\007 says: %s\n' "$SSH_NOISE" >&2
  exit 255
fi
while [ "$#" -gt 0 ]; do
  case "$1" in
    --) shift; break ;;
    -o|-l|-p|-F|-i|-w) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
# A host that does not answer.
if [ -n "${FAIL_HOST:-}" ] && [ "${1:-}" = "$FAIL_HOST" ]; then
  exit 255
fi
# host
if [ "$#" -lt 1 ]; then
  echo "fake-ssh: missing host" >&2
  exit 2
fi
shift
if [ "$#" -eq 0 ]; then
  echo "fake-ssh: missing command" >&2
  exit 2
fi
# Stop the sync once the install command is on its way to the remote.
if [ -n "${SSH_KILL_INSTALL:-}" ] && [[ "$*" == *"recipients list"* ]]; then
  kill -TERM "$PPID"
  exit 0
fi
# The primary gave up and removed its temporary file before the install ran.
if [ -n "${DROP_INSTALL:-}" ] && [[ "$*" == *"recipients list"* ]]; then
  rm -f "$(dirname -- "$OMASEAL_REPLICA_PATH")"/store.json.omaseal-sync.*.tmp
fi
# The connection drops mid-install, before the temporary file is moved, and the
# remote command keeps running until "release" appears.
if [ -n "${DROP_MID_INSTALL:-}" ] && [ ! -f "$DROP_MID_INSTALL/paused" ] && [[ "$*" == *"recipients list"* ]]; then
  {
    (
      mv() {
        case "$2" in
          *.tmp)
            touch "$DROP_MID_INSTALL/paused"
            while [ ! -f "$DROP_MID_INSTALL/release" ]; do sleep 0.05; done ;;
        esac
        command mv "$@"
      }
      eval "$@"
    ) && status=0 || status=$?
    echo "$status" > "$DROP_MID_INSTALL/done"
  } >/dev/null 2>&1 &
  until [ -f "$DROP_MID_INSTALL/paused" ]; do sleep 0.05; done
  exit 255
fi
# The connection is lost before the install starts.
if [ -n "${DROP_BEFORE_INSTALL:-}" ] && [[ "$*" == *"recipients list"* ]]; then
  exit 255
fi
# The temporary file is cut short before the install reads it.
if [ -n "${CUT_TMP:-}" ] && [[ "$*" == *"recipients list"* ]]; then
  for f in "$(dirname -- "$OMASEAL_REPLICA_PATH")"/store.json.omaseal-sync.*.tmp; do
    head -c 100 "$f" > "$f.cut" && cat "$f.cut" > "$f" && rm -f "$f.cut"
  done
fi
# A rename that fails: of the new store into place, or of the saved copy.
if [ -n "${FAIL_MV:-}" ]; then
  mv() {
    case "$3" in
      *"$FAIL_MV") return 1 ;;
    esac
    command mv "$@"
  }
fi
# A Mac without developer tools: python3 is a stub that only says so.
if [ -n "${NO_PYTHON:-}" ]; then
  python3() { echo "xcode-select: note: No developer tools were found" >&2; return 1; }
fi
# BusyBox flock without -w.
if [ -n "${BUSYBOX_FLOCK:-}" ]; then
  flock() { [ "$1" != "-w" ] && command flock "$@"; }
fi
# A remote without flock(1), such as macOS.
if [ -n "${NO_FLOCK:-}" ]; then
  command() { [ "$*" != "-v flock" ] && builtin command "$@"; }
fi
# Remaining is the remote command. Run it locally.
if [ -n "${SHA256_LIE:-}" ]; then
  # Wrap sha256sum/shasum so a verify step sees the wrong digest.
  liebin="$(dirname -- "$0")/lie"
  mkdir -p "$liebin"
  if [ ! -x "$liebin/sha256sum" ]; then
    printf '%s\n' '#!/usr/bin/env bash' "echo ${SHA256_LIE}  \"\$2\"" > "$liebin/sha256sum"
    printf '%s\n' '#!/usr/bin/env bash' "echo ${SHA256_LIE}  \"\$3\"" > "$liebin/shasum"
    chmod +x "$liebin/sha256sum" "$liebin/shasum"
  fi
  PATH="$liebin:$PATH" eval "$@"
else
  eval "$@"
fi
SH
cat > "$BIN/scp" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
# Drop scp options and an optional --, then src and host:dest.
printf 'scp %s\n' "$*" >> "${SSH_LOG:-/dev/null}"
# A write to the live store while a transfer is running, once.
if [ -n "${SCP_HOOK:-}" ] && [ -f "$SCP_HOOK" ]; then
  mv -- "$SCP_HOOK" "$OMASEAL_STORE"
fi
# Stop the sync (the parent) in the middle of a transfer.
if [ -n "${SCP_KILL:-}" ]; then
  dest="${!#}"
  src="${*: -2:1}"
  cp -- "$src" "${dest#*:}"
  kill -TERM "$PPID"
  exit 0
fi
while [ "$#" -gt 0 ]; do
  case "$1" in
    --) shift; break ;;
    -o|-P|-F|-i|-c|-l) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
if [ "$#" -ne 2 ]; then
  echo "fake-scp: expected src dest, got: $*" >&2
  exit 2
fi
src=$1
dest=$2
# strip host:
dest="${dest#*:}"
# This copy is half written when the abandoned install goes on, and then its
# connection is lost too.
if [ -n "${HALF_SCP:-}" ] && [ -f "$HALF_SCP/paused" ]; then
  head -c 100 "$src" > "$dest"
  touch "$HALF_SCP/release"
  for _ in $(seq 200); do [ -f "$HALF_SCP/done" ] && break; sleep 0.05; done
  exit 255
fi
cp -- "$src" "$dest"
SH
# The replica-mode check the sync script runs on the remote.
cat > "$BIN/omaseal" <<'SH'
#!/usr/bin/env bash
[ "$*" = "recipients list --json" ] || exit 2
# The connection drops while the replica-mode query runs.
if [ -n "${DROP_IN_QUERY:-}" ]; then
  rm -f "$(dirname -- "$OMASEAL_REPLICA_PATH")"/store.json.omaseal-sync.*.tmp
fi
if [ -n "${FD_LOG:-}" ]; then
  if { : >&9; } 2>/dev/null; then echo open >> "$FD_LOG"; else echo closed >> "$FD_LOG"; fi
fi
[ -z "${STATE_LOG:-}" ] || printf '%s\n' "${XDG_STATE_HOME-unset}" >> "$STATE_LOG"
replica="${FAKE_REPLICA:-true}"
[ -z "${FAKE_REPLICA_FILE:-}" ] || replica="$(cat "$FAKE_REPLICA_FILE")"
printf '{"local":"age1fake","replica":%s,"recipients":[]}\n' "$replica"
SH
chmod +x "$BIN/ssh" "$BIN/scp" "$BIN/omaseal"

export PATH="$BIN:$PATH"
export OMASEAL_SSH="$BIN/ssh"
export OMASEAL_SCP="$BIN/scp"
export OMASEAL_REPLICA_HOST="replica-host"
export OMASEAL_REPLICA_PATH="$DST/store.json"

# Build a store.json whose ct values are base64(raw age v1) with N stanzas.
# Args: out_path stanzas item_count [format]
# format 1 (default): {"items":{key:{...}}} — legacy
# format 2: {"format":2,"items":[{key,ct,...},...]} — engine marshalNativeDoc
make_store() {
  local out="$1" n="${2:-2}" items="${3:-1}" fmt="${4:-1}"
  python3 - "$out" "$n" "$items" "$fmt" <<'PY'
import base64, json, os, sys
from pathlib import Path

out, n, items, fmt = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
n = max(n, 0)

def ct(stanzas: int) -> str:
    lines = ["age-encryption.org/v1"]
    for i in range(stanzas):
        lines.append("-> X25519 " + ("A" * 43))
        lines.append("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
    lines.append("--- DUMMYMAC")
    raw = "\n".join(lines).encode("ascii") + b"\n" + b"\x00fake"
    return base64.b64encode(raw).decode("ascii")

if fmt == 2:
    recs = []
    for i in range(items):
        recs.append({
            "key": f"svc{i}/acct",
            "ct": ct(n),
            "created": 1,
            "updated": 1,
        })
    doc = {"format": 2, "items": recs}
else:
    doc = {"items": {}}
    for i in range(items):
        doc["items"][f"svc{i}/acct"] = {
            "ct": ct(n),
            "created": 1,
            "updated": 1,
        }
out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
os.chmod(out, 0o600)
PY
}

hash_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "$1" | awk '{print $1}'
  else
    shasum -a 256 -- "$1" | awk '{print $1}'
  fi
}

# --- fixtures ---
make_store "$SRC/store.json" 2 2
# Identity and lock files must never be copied.
printf 'FAKE-IDENTITY\n' > "$SRC/identity.age"
printf 'age1fake\n' > "$SRC/identity.pub"
printf 'lock\n' > "$SRC/store.lock"
printf '{}\n' > "$SRC/recipients.json"
# A previous replica store, to prove a failed transfer leaves it in place.
printf '{"items":{"old/one":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$DST/store.json"
# Identity files already on the replica must also stay untouched.
printf 'REPLICA-IDENTITY\n' > "$DST/identity.age"
printf 'age1mini\n' > "$DST/identity.pub"
mini_id_hash="$(hash_of "$DST/identity.age")"

export OMASEAL_STORE="$SRC/store.json"

# 0. A replica host is required — there is no default host
set +e
host_out="$(
  env -u OMASEAL_REPLICA_HOST -u OMASEAL_REPLICA_HOSTS "$SYNC" --dry-run 2>&1
)"
host_rc=$?
set -e
assert_eq "unset replica host exits 1" "$host_rc" "1"
assert "unset replica host names OMASEAL_REPLICA_HOST" grep -q "OMASEAL_REPLICA_HOST" <<<"$host_out"

# 1. dry-run does not change the destination or copy identities
before_dst="$(hash_of "$DST/store.json")"
set +e
dry_out="$("$SYNC" --dry-run 2>&1)"
dry_rc=$?
set -e
assert_eq "dry-run exits 0" "$dry_rc" "0"
assert_eq "dry-run leaves dest store unchanged" "$(hash_of "$DST/store.json")" "$before_dst"
assert "dry-run mentions dry-run" grep -q "dry-run" <<<"$dry_out"
assert "dry-run did not create a temp leftover" \
  no_temp_leftover "$DST"
assert "dry-run did not copy identity.age" \
  bash -c 'grep -q REPLICA-IDENTITY "'"$DST"'/identity.age"'

# 2. atomic swap: dest becomes the source, no temp leftover, identities stay
set +e
"$SYNC" >/dev/null
sync_rc=$?
set -e
assert_eq "sync exits 0" "$sync_rc" "0"
assert_eq "atomic swap: dest matches source hash" "$(hash_of "$DST/store.json")" "$(hash_of "$SRC/store.json")"
assert "atomic swap: dest is valid JSON with two items" \
  python3 - "$DST/store.json" <<'PY'
import json, sys
from pathlib import Path
doc = json.loads(Path(sys.argv[1]).read_text())
assert "svc0/acct" in doc["items"] and "svc1/acct" in doc["items"]
PY
assert "atomic swap leaves no temp file" \
  no_temp_leftover "$DST"
assert_eq "identity.age on dest was not overwritten" "$(hash_of "$DST/identity.age")" "$mini_id_hash"
assert "identity.pub on dest was not overwritten" \
  bash -c 'grep -q age1mini "'"$DST"'/identity.pub"'
assert "recipients.json was not copied to dest" \
  bash -c '[ ! -f "'"$DST"'/recipients.json" ]'
# The push creates the replica's lock file; the source one is not copied.
assert "store.lock was not copied to dest" \
  bash -c '[ ! -s "'"$DST"'/store.lock" ]'
# source identities still present (not consumed)
assert "source identity.age still in place" \
  bash -c 'grep -q FAKE-IDENTITY "'"$SRC"'/identity.age"'

# 3. checksum mismatch: dest left unchanged, non-zero exit, no temp leftover
printf '{"items":{"keep/me":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$DST/store.json"
keep_hash="$(hash_of "$DST/store.json")"
set +e
mismatch_out="$(SHA256_LIE=0000000000000000000000000000000000000000000000000000000000000000 "$SYNC" 2>&1)"
mismatch_rc=$?
set -e
assert "checksum mismatch exits non-zero" bash -c "[ $mismatch_rc -ne 0 ]"
assert "checksum mismatch message mentions checksum" \
  output_has "$mismatch_out" "checksum mismatch"
assert_eq "checksum mismatch leaves dest unchanged" "$(hash_of "$DST/store.json")" "$keep_hash"
assert "checksum mismatch leaves no temp file" \
  no_temp_leftover "$DST"
assert_eq "checksum mismatch did not touch dest identity.age" "$(hash_of "$DST/identity.age")" "$mini_id_hash"

# 4. single-recipient store is refused
make_store "$SRC/store.json" 1 1
printf '{"items":{"keep/me":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$DST/store.json"
keep_hash="$(hash_of "$DST/store.json")"
set +e
single_out="$("$SYNC" 2>&1)"
single_rc=$?
set -e
assert "single-recipient store exits non-zero" bash -c "[ $single_rc -ne 0 ]"
assert "single-recipient message mentions multi-recipient" \
  output_has "$single_out" "multi-recipient"
assert_eq "single-recipient refuse leaves dest unchanged" "$(hash_of "$DST/store.json")" "$keep_hash"

# 5. refusing a non-store.json local path
set +e
bad_out="$(OMASEAL_STORE="$SRC/identity.age" "$SYNC" 2>&1)"
bad_rc=$?
set -e
assert "refuse identity.age as OMASEAL_STORE" bash -c "[ $bad_rc -ne 0 ]"
assert "refuse identity.age mentions store.json" \
  output_has "$bad_out" "store.json"

# 6. replica-check writes status, never writes the store
make_store "$DST/store.json" 2 2
dest_hash_before="$(hash_of "$DST/store.json")"
id_before="$(hash_of "$DST/identity.age")"
STATUS="$tmpdir/status/replica-status.json"
set +e
OMASEAL_STORE="$DST/store.json" OMASEAL_REPLICA_STATUS="$STATUS" "$CHECK" >/dev/null
check_rc=$?
set -e
assert_eq "replica-check exits 0" "$check_rc" "0"
assert "replica-check wrote status file" test -f "$STATUS"
assert "replica-check status ok=true and has last_sync" \
  python3 - "$STATUS" <<'PY'
import json, sys
from pathlib import Path
doc = json.loads(Path(sys.argv[1]).read_text())
assert doc["ok"] is True
assert doc["error"] is None
assert doc["last_sync"]
assert doc["checksum"]
assert doc["item_count"] == 2
PY
assert_eq "replica-check did not write the store" "$(hash_of "$DST/store.json")" "$dest_hash_before"
assert_eq "replica-check did not write identity.age" "$(hash_of "$DST/identity.age")" "$id_before"

# 7. replica-check fails closed on a broken store, still does not write it
printf 'not-json\n' > "$DST/store.json"
broken_hash="$(hash_of "$DST/store.json")"
set +e
OMASEAL_STORE="$DST/store.json" OMASEAL_REPLICA_STATUS="$STATUS" "$CHECK" >/dev/null 2>&1
badcheck_rc=$?
set -e
assert "replica-check on broken store exits non-zero" bash -c "[ $badcheck_rc -ne 0 ]"
assert "replica-check records ok=false" \
  python3 - "$STATUS" <<'PY'
import json, sys
from pathlib import Path
doc = json.loads(Path(sys.argv[1]).read_text())
assert doc["ok"] is False
assert doc["error"]
PY
assert_eq "replica-check did not repair or replace a broken store" "$(hash_of "$DST/store.json")" "$broken_hash"

# 8-12. replica-check reads format 1 and format 2 (engine since v0.5.0),
# counts live items the way `omaseal list` does, and fails closed on a
# format newer than it supports. Fixture ct values are placeholders; the
# check never decrypts.
write_fixture() {
  python3 - "$1" "$2" <<'PY'
import json, os, sys
from pathlib import Path
kind = sys.argv[2]
v = lambda n: {"v": n, "ct": "YQ==", "created": n}
if kind == "f1":
    doc = {"items": {"a/x": {"ct": "YQ==", "created": 1, "updated": 1},
                     "b/x": {"ct": "YQ==", "created": 1, "updated": 1}}}
elif kind == "f2":
    doc = {"format": 2, "items": [
        {"key": "a/x", "ct": "YQ==", "created": 1, "updated": 2, "versions": [v(1), v(2)], "last_v": 2},
        {"key": "b/x", "ct": "YQ==", "created": 1, "updated": 1, "versions": [v(1)], "last_v": 1},
        {"key": "c/x", "ct": "YQ==", "created": 1, "updated": 1, "versions": [v(1)], "last_v": 1}]}
elif kind == "f2tomb":
    doc = {"format": 2, "items": [
        {"key": "live/x", "ct": "YQ==", "created": 1, "updated": 1, "versions": [v(1)], "last_v": 1},
        {"key": "deleted/x", "ct": "YQ==", "created": 1, "updated": 3, "versions": [v(1), v(2)], "tomb": True, "last_v": 2},
        {"key": "purged/x", "ct": "", "created": 1, "updated": 4, "tomb": True, "last_v": 3}]}
elif kind == "f2empty":
    doc = {"format": 2, "items": []}
elif kind == "f3":
    doc = {"format": 3, "items": []}
elif kind == "f2badrec":
    doc = {"format": 2, "items": [{"ct": "YQ=="}]}
out = Path(sys.argv[1])
out.write_text(json.dumps(doc) + "\n", encoding="utf-8")
os.chmod(out, 0o600)
PY
}

# Runs replica-check on a fixture. Sets rc_out / out_out; asserts the store
# bytes are untouched.
run_check_on() {
  write_fixture "$DST/store.json" "$1"
  local before
  before="$(hash_of "$DST/store.json")"
  set +e
  out_out="$(OMASEAL_STORE="$DST/store.json" OMASEAL_REPLICA_STATUS="$STATUS" "$CHECK" 2>&1)"
  rc_out=$?
  set -e
  assert_eq "replica-check ($1) did not write the store" "$(hash_of "$DST/store.json")" "$before"
}

status_is() {
  python3 - "$STATUS" "$1" "$2" <<'PY'
import json, sys
from pathlib import Path
doc = json.loads(Path(sys.argv[1]).read_text())
want_ok = sys.argv[2] == "true"
assert doc["ok"] is want_ok, doc
if want_ok:
    assert doc["error"] is None and doc["checksum"] and doc["last_sync"], doc
    assert doc["item_count"] == int(sys.argv[3]), doc
else:
    assert doc["error"] and doc["item_count"] is None, doc
PY
}

run_check_on f1
assert_eq "replica-check format 1 exits 0" "$rc_out" "0"
assert "replica-check format 1 status ok, 2 items" status_is true 2
assert "replica-check format 1 prints items=2" output_has "$out_out" "ok items=2 "

run_check_on f2
assert_eq "replica-check format 2 exits 0" "$rc_out" "0"
assert "replica-check format 2 status ok, 3 items" status_is true 3
assert "replica-check format 2 prints items=3" output_has "$out_out" "ok items=3 "

run_check_on f2tomb
assert_eq "replica-check format 2 with tombstones exits 0" "$rc_out" "0"
assert "replica-check counts live items only (deleted + purged excluded)" status_is true 1
assert "replica-check tombstones prints items=1" output_has "$out_out" "ok items=1 "

run_check_on f2empty
assert_eq "replica-check empty format 2 exits 0" "$rc_out" "0"
assert "replica-check empty format 2 status ok, 0 items" status_is true 0

run_check_on f3
assert "replica-check newer format exits non-zero" bash -c "[ $rc_out -ne 0 ]"
assert "replica-check newer format records ok=false" status_is false 0
assert "replica-check newer format says upgrade" output_has "$out_out" "upgrade omaseal"

run_check_on f2badrec
assert "replica-check format 2 record without key exits non-zero" bash -c "[ $rc_out -ne 0 ]"
assert "replica-check record without key records ok=false" status_is false 0
# --- replica safety, SSH pinning and snapshots ---
run_sync() {
  set +e
  run_out="$("$SYNC" "$@" 2>&1)"
  run_rc=$?
  set -e
}

# A valid store under another name: only the basename check can refuse it.
make_store "$tmpdir/identity.age" 2 1
keep_hash="$(hash_of "$DST/store.json")"
set +e
guard_out="$(OMASEAL_STORE="$tmpdir/identity.age" "$SYNC" 2>&1)"
guard_rc=$?
set -e
assert_eq "identity.age with store contents is refused" "$guard_rc" "1"
assert "refusal is the store-only guard" output_has "$guard_out" "only store.json may be synced"
assert_eq "identity.age refusal leaves dest unchanged" "$(hash_of "$DST/store.json")" "$keep_hash"

# The previous replica store is kept, and an unchanged push does not lose it.
make_store "$DST/store.json" 2 1
old_hash="$(hash_of "$DST/store.json")"
make_store "$SRC/store.json" 2 2
rm -f "$DST/store.json.prev"
export SSH_LOG="$tmpdir/ssh.log"
run_sync
unset SSH_LOG
assert_eq "changed push exits 0" "$run_rc" "0"
assert_eq "previous store is kept" "$(hash_of "$DST/store.json.prev")" "$old_hash"
assert_eq "previous store is 0600" "$(stat -c %a "$DST/store.json.prev" 2>/dev/null || stat -f %Lp "$DST/store.json.prev")" "600"
run_sync
assert_eq "unchanged push exits 0" "$run_rc" "0"
assert_eq "unchanged push keeps the older copy" "$(hash_of "$DST/store.json.prev")" "$old_hash"
assert "unchanged push leaves no temp file" no_temp_leftover "$DST"

for tool in ssh scp; do
  for opt in BatchMode=yes StrictHostKeyChecking=yes ForwardAgent=no ForwardX11=no ClearAllForwardings=yes; do
    assert "every $tool call pins $opt" bash -c \
      "grep -q '^$tool ' '$tmpdir/ssh.log' && ! grep '^$tool ' '$tmpdir/ssh.log' | grep -qv -- '-o $opt '"
  done
done

# A machine that left replica mode is not overwritten.
make_store "$SRC/store.json" 2 3
keep_hash="$(hash_of "$DST/store.json")"
export FAKE_REPLICA=false
run_sync
unset FAKE_REPLICA
assert_eq "writable remote exits 1" "$run_rc" "1"
assert_eq "writable remote keeps its store" "$(hash_of "$DST/store.json")" "$keep_hash"
assert "writable remote message says what to change" output_has "$run_out" "recipients rm"
assert "writable remote leaves no temp file" no_temp_leftover "$DST"

# A store with no live item is refused unless asked for.
for empty in '{"format":2,"items":[]}' \
  '{"format":2,"items":[{"key":"a/b","ct":"","tomb":true,"last_v":1}]}'; do
  printf '%s\n' "$empty" > "$SRC/store.json"
  keep_hash="$(hash_of "$DST/store.json")"
  run_sync
  assert_eq "empty store exits 1" "$run_rc" "1"
  assert "empty store message names the override" output_has "$run_out" "allow-empty"
  assert_eq "empty store leaves dest unchanged" "$(hash_of "$DST/store.json")" "$keep_hash"
done
run_sync --allow-empty
assert_eq "allowed empty store exits 0" "$run_rc" "0"
assert_eq "allowed empty store is installed" "$(hash_of "$DST/store.json")" "$(hash_of "$SRC/store.json")"
assert_eq "allowed empty store keeps the previous copy" "$(hash_of "$DST/store.json.prev")" "$keep_hash"

# Stopped mid-transfer: neither end keeps the temporary copy.
make_store "$SRC/store.json" 2 2
keep_hash="$(hash_of "$DST/store.json")"
snapdir="$tmpdir/snapshots"
mkdir -p "$snapdir"
old_runtime="${XDG_RUNTIME_DIR-}"
export XDG_RUNTIME_DIR="$snapdir"
export SCP_KILL=1
run_sync
unset SCP_KILL
assert_eq "TERM exits 143" "$run_rc" "143"
assert "TERM leaves no remote temp file" no_temp_leftover "$DST"
assert_eq "TERM leaves dest unchanged" "$(hash_of "$DST/store.json")" "$keep_hash"
assert_eq "TERM removes the local snapshot" "$(find "$snapdir" -name 'omaseal-sync.*' -type d)" ""
run_sync
assert_eq "normal run exits 0" "$run_rc" "0"
assert_eq "normal run removes the local snapshot" "$(find "$snapdir" -name 'omaseal-sync.*' -type d)" ""
export XDG_RUNTIME_DIR="$old_runtime"

# Once the install has started, a stop leaves its temporary file to it.
make_store "$SRC/store.json" 2 2
export SSH_KILL_INSTALL=1
run_sync
unset SSH_KILL_INSTALL
assert_eq "TERM during install exits 143" "$run_rc" "143"
assert_eq "install keeps its temporary file" \
  "$(find "$DST" -maxdepth 1 -name 'store.json.omaseal-sync.*.tmp' | wc -l | tr -d ' ')" "1"
rm -f "$DST"/store.json.omaseal-sync.*.tmp

# Hold the destination store.lock, leave replica mode while a push waits, then
# release: the push must see the new mode. Once per locking method.
hold_lock() {
  rm -f "$tmpdir/locked"
  python3 -c 'import fcntl, sys, time
f = open(sys.argv[1], "a")
fcntl.flock(f, fcntl.LOCK_EX)
open(sys.argv[2], "w").close()
time.sleep(float(sys.argv[3]))
open(sys.argv[4], "w").write("false")' "$DST/store.lock" "$tmpdir/locked" "$1" "$tmpdir/replica" &
  holder=$!
  while [ ! -f "$tmpdir/locked" ]; do sleep 0.05; done
}
for no_flock in "" 1; do
  make_store "$SRC/store.json" 2 3
  make_store "$DST/store.json" 2 1
  keep_hash="$(hash_of "$DST/store.json")"
  echo true > "$tmpdir/replica"
  hold_lock 2
  export NO_FLOCK="$no_flock" FAKE_REPLICA_FILE="$tmpdir/replica"
  run_sync
  wait "$holder"
  assert_eq "disable under lock: push refused (${no_flock:-flock})" "$run_rc" "1"
  assert_eq "disable under lock: dest kept (${no_flock:-flock})" "$(hash_of "$DST/store.json")" "$keep_hash"
  echo true > "$tmpdir/replica"
  run_sync
  unset NO_FLOCK FAKE_REPLICA_FILE
  assert_eq "free lock: push installs (${no_flock:-flock})" "$run_rc" "0"
done

# The wait is bounded.
sed 's/^REMOTE_LOCK_WAIT=30$/REMOTE_LOCK_WAIT=1/' "$SYNC" > "$tmpdir/omaseal-sync-short"
chmod +x "$tmpdir/omaseal-sync-short"
for no_flock in "" 1; do
  make_store "$SRC/store.json" 2 2
  make_store "$DST/store.json" 2 1
  keep_hash="$(hash_of "$DST/store.json")"
  hold_lock 4
  set +e
  run_out="$(NO_FLOCK="$no_flock" timeout 20 "$tmpdir/omaseal-sync-short" 2>&1)"
  run_rc=$?
  set -e
  assert_eq "held lock: push gives up (${no_flock:-flock})" "$run_rc" "1"
  assert "held lock: message (${no_flock:-flock})" output_has "$run_out" "store locked"
  assert_eq "held lock: dest kept (${no_flock:-flock})" "$(hash_of "$DST/store.json")" "$keep_hash"
  assert "held lock: no temp file (${no_flock:-flock})" no_temp_leftover "$DST"
  wait "$holder"
done

# The connection dropped while the replica waited: the previous copy stays.
make_store "$SRC/store.json" 2 3
make_store "$DST/store.json" 2 1
make_store "$DST/store.json.prev" 2 5
keep_hash="$(hash_of "$DST/store.json")"
prev_hash="$(hash_of "$DST/store.json.prev")"
export DROP_INSTALL=1
run_sync
unset DROP_INSTALL
assert_eq "dropped push exits 1" "$run_rc" "1"
assert_eq "dropped push keeps the store" "$(hash_of "$DST/store.json")" "$keep_hash"
assert_eq "dropped push keeps the previous copy" "$(hash_of "$DST/store.json.prev")" "$prev_hash"
export DROP_IN_QUERY=1
run_sync
unset DROP_IN_QUERY
assert_eq "drop during the query exits 1" "$run_rc" "1"
assert_eq "drop during the query keeps the store" "$(hash_of "$DST/store.json")" "$keep_hash"
assert_eq "drop during the query keeps the previous copy" "$(hash_of "$DST/store.json.prev")" "$prev_hash"

# The connection drops mid-install: the install finishes and nothing is lost.
make_store "$SRC/store.json" 2 3
make_store "$DST/store.json" 2 1
make_store "$DST/store.json.prev" 2 5
keep_hash="$(hash_of "$DST/store.json")"
older_hash="$(hash_of "$DST/store.json.prev")"
mkdir -p "$tmpdir/mid"
export DROP_MID_INSTALL="$tmpdir/mid"
run_sync
unset DROP_MID_INSTALL
touch "$tmpdir/mid/release"
for _ in $(seq 200); do [ -f "$tmpdir/mid/done" ] && break; sleep 0.05; done
if [ "$(hash_of "$DST/store.json")" = "$keep_hash" ]; then
  assert_eq "lost connection: a failed install keeps the older copy" "$(hash_of "$DST/store.json.prev")" "$older_hash"
fi
assert_eq "lost connection exits 1" "$run_rc" "1"
assert "lost connection says it may finish" output_has "$run_out" "may still finish"
assert_eq "lost connection: the install succeeds" "$(cat "$tmpdir/mid/done")" "0"
assert_eq "lost connection: new store installed" "$(hash_of "$DST/store.json")" "$(hash_of "$SRC/store.json")"
assert_eq "lost connection: replaced store kept" "$(hash_of "$DST/store.json.prev")" "$keep_hash"
assert "lost connection: no temp file" no_temp_leftover "$DST"

# One replica listed under two names, and the first connection is lost: the
# abandoned install must not pick up the second copy.
make_store "$SRC/store.json" 3 3
make_store "$DST/store.json" 3 1
mkdir -p "$tmpdir/twice"
export DROP_MID_INSTALL="$tmpdir/twice" HALF_SCP="$tmpdir/twice"
export OMASEAL_REPLICA_HOSTS="replica-name-1,replica-name-2"
run_sync
unset DROP_MID_INSTALL HALF_SCP OMASEAL_REPLICA_HOSTS
assert_eq "two names: run exits 1" "$run_rc" "1"
assert_eq "two names: abandoned install finished" "$(cat "$tmpdir/twice/done")" "0"
assert_eq "two names: the store is whole" "$(hash_of "$DST/store.json")" "$(hash_of "$SRC/store.json")"
rm -f "$DST"/store.json.omaseal-sync.*.tmp

# A temporary file that changed after it was checked is not installed.
make_store "$SRC/store.json" 2 3
make_store "$DST/store.json" 2 1
keep_hash="$(hash_of "$DST/store.json")"
prev_hash="$(hash_of "$DST/store.json.prev")"
export CUT_TMP=1
run_sync
unset CUT_TMP
assert_eq "changed temp file: exits 1" "$run_rc" "1"
assert_eq "changed temp file: store kept" "$(hash_of "$DST/store.json")" "$keep_hash"
assert_eq "changed temp file: previous copy kept" "$(hash_of "$DST/store.json.prev")" "$prev_hash"

# No random name, no copy.
mkdir -p "$tmpdir/norand"
printf '#!/bin/sh\nexit 1\n' > "$tmpdir/norand/od"
chmod +x "$tmpdir/norand/od"
old_path="$PATH"
export PATH="$tmpdir/norand:$PATH"
run_sync
export PATH="$old_path"
assert_eq "no random value: exits 1" "$run_rc" "1"
assert "no random value: says so" output_has "$run_out" "random temporary file name"
assert "no random value: nothing copied" no_temp_leftover "$DST"
assert_eq "no random value: store kept" "$(hash_of "$DST/store.json")" "$keep_hash"

# Left-over temporary files are private and the next push removes them, but
# not one newer than its own.
make_store "$SRC/store.json" 2 4
chmod 644 "$SRC/store.json"
export DROP_BEFORE_INSTALL=1
run_sync
unset DROP_BEFORE_INSTALL
leftover="$(find "$DST" -maxdepth 1 -name 'store.json.omaseal-sync.*.tmp')"
assert "dropped connection leaves one temp file" test -f "$leftover"
assert_eq "left-over temp file is 0600" "$(stat -c %a "$leftover" 2>/dev/null || stat -f %Lp "$leftover")" "600"
touch -t 203701010000 "$DST/store.json.omaseal-sync.newer.tmp"
run_sync
assert_eq "push after a drop exits 0" "$run_rc" "0"
assert "push removes the left-over file" test ! -e "$leftover"
assert "push keeps a newer temp file" test -e "$DST/store.json.omaseal-sync.newer.tmp"
rm -f "$DST/store.json.omaseal-sync.newer.tmp"

# A failed replace keeps the older copy; a failed copy publish says where it is.
make_store "$SRC/store.json" 2 3
make_store "$DST/store.json" 2 1
make_store "$DST/store.json.prev" 2 5
keep_hash="$(hash_of "$DST/store.json")"
prev_hash="$(hash_of "$DST/store.json.prev")"
export FAIL_MV=/store.json
run_sync
unset FAIL_MV
assert_eq "failed replace exits 1" "$run_rc" "1"
assert_eq "failed replace keeps the store" "$(hash_of "$DST/store.json")" "$keep_hash"
assert_eq "failed replace keeps the previous copy" "$(hash_of "$DST/store.json.prev")" "$prev_hash"
assert "failed replace leaves no temp file" no_temp_leftover "$DST"
assert "failed replace leaves no copy behind" test ! -e "$DST/store.json.prev.new"
export FAIL_MV=/store.json.prev
run_sync
unset FAIL_MV
assert_eq "failed copy publish exits 1" "$run_rc" "1"
assert "failed copy publish says where it is" output_has "$run_out" "store.json.prev.new"
assert_eq "failed copy publish installed the store" "$(hash_of "$DST/store.json")" "$(hash_of "$SRC/store.json")"
assert_eq "failed copy publish keeps the replaced store" "$(hash_of "$DST/store.json.prev.new")" "$keep_hash"
rm -f "$DST/store.json.prev.new"

# Nothing usable to lock with: say what is missing and change nothing.
make_store "$DST/store.json" 2 1
keep_hash="$(hash_of "$DST/store.json")"
prev_hash="$(hash_of "$DST/store.json.prev")"
for tools in "NO_FLOCK" "BUSYBOX_FLOCK"; do
  export "$tools=1" NO_PYTHON=1
  run_sync
  unset "$tools" NO_PYTHON
  assert_eq "no lock tool exits 1 ($tools)" "$run_rc" "1"
  assert "no lock tool names what to install ($tools)" output_has "$run_out" "xcode-select --install"
  assert_eq "no lock tool does not claim a held lock ($tools)" "$(grep -c 'store locked' <<<"$run_out")" "0"
  assert_eq "no lock tool keeps the store ($tools)" "$(hash_of "$DST/store.json")" "$keep_hash"
  assert_eq "no lock tool keeps the previous copy ($tools)" "$(hash_of "$DST/store.json.prev")" "$prev_hash"
done
export BUSYBOX_FLOCK=1 FD_LOG="$tmpdir/fd.log"
run_sync
unset BUSYBOX_FLOCK FD_LOG
assert_eq "BusyBox flock with python3 installs" "$run_rc" "0"
assert_eq "omaseal does not inherit the store lock" "$(cat "$tmpdir/fd.log")" "closed"

# The mode check asks about the store being replaced.
custom="$tmpdir/custom-state"
mkdir -p "$custom/omaseal/native"
make_store "$SRC/store.json" 2 2
export STATE_LOG="$tmpdir/state.log"
OMASEAL_REPLICA_PATH="$custom/omaseal/native/store.json" run_sync
unset STATE_LOG
assert_eq "custom replica path exits 0" "$run_rc" "0"
assert_eq "mode check uses the selected state dir" "$(cat "$tmpdir/state.log")" "$custom"

export SSH_NOISE="Host key verification failed"
run_sync
unset SSH_NOISE
assert "host key hint covers Tailscale SSH" output_has "$run_out" "sshHostKeys"

# A write during the transfer: what was checked is what is sent, then the
# newer store follows.
make_store "$SRC/store.json" 2 2
make_store "$tmpdir/newer.json" 2 4
newer_hash="$(hash_of "$tmpdir/newer.json")"
export SCP_HOOK="$tmpdir/newer.json"
run_sync
unset SCP_HOOK
assert_eq "write during transfer exits 0" "$run_rc" "0"
assert "write during transfer is pushed again" output_has "$run_out" "pushing again"
assert_eq "replica ends with the newer store" "$(hash_of "$DST/store.json")" "$newer_hash"

# An offline host does not keep the others on the older store, is not tried
# again in the same run, and the run still fails.
make_store "$SRC/store.json" 4 2
make_store "$tmpdir/newer.json" 4 3
newer_hash="$(hash_of "$tmpdir/newer.json")"
export SCP_HOOK="$tmpdir/newer.json" FAIL_HOST=offline-host
export OMASEAL_REPLICA_HOSTS=offline-host,replica-b
export SSH_LOG="$tmpdir/offline-ssh.log"
: > "$SSH_LOG"
run_sync
unset SCP_HOOK SSH_LOG
assert_eq "offline host: run fails" "$run_rc" "1"
assert_eq "offline host: healthy host gets the newer store" "$(hash_of "$DST/store.json")" "$newer_hash"
assert_eq "offline host: tried once" "$(grep -c 'offline-host' "$tmpdir/offline-ssh.log")" "1"
assert "offline host: counted as failed in the last round" output_has "$run_out" "1 ok, 1 failed"
export OMASEAL_REPLICA_HOSTS=offline-host
make_store "$tmpdir/newer.json" 4 4
export SCP_HOOK="$tmpdir/newer.json"
run_sync
unset SCP_HOOK FAIL_HOST OMASEAL_REPLICA_HOSTS
rm -f "$tmpdir/newer.json"
assert_eq "only offline hosts: run fails" "$run_rc" "1"
assert "only offline hosts: no further round" test "${run_out/pushing again/}" = "$run_out"

# Remote text reaches the terminal without control characters.
export SSH_NOISE="Host key verification failed."
run_sync
unset SSH_NOISE
assert "unknown host key fails" bash -c "[ $run_rc -ne 0 ]"
assert "unknown host key says how to add it" output_has "$run_out" "ssh-keygen -lf"
assert_eq "escape bytes are removed" "${run_out//$'\033'/}" "$run_out"

# --- three-device path: primary + two replicas ---
DST_B="$tmpdir/dst-b"
DST_C="$tmpdir/dst-c"
mkdir -p "$DST_B" "$DST_C"
printf 'REPLICA-B-IDENTITY\n' > "$DST_B/identity.age"
printf 'age1replica-b\n' > "$DST_B/identity.pub"
printf 'REPLICA-C-IDENTITY\n' > "$DST_C/identity.age"
printf 'age1replica-c\n' > "$DST_C/identity.pub"
printf '{"items":{"old/b":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$DST_B/store.json"
printf '{"items":{"old/c":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$DST_C/store.json"
id_b_hash="$(hash_of "$DST_B/identity.age")"
id_c_hash="$(hash_of "$DST_C/identity.age")"

# Host-routed ssh/scp: formula resolve and file ops land under the mapped root.
cat > "$BIN/ssh" <<SH
#!/usr/bin/env bash
set -euo pipefail
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --) shift; break ;;
    -o|-l|-p|-F|-i|-w) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
if [ "\$#" -lt 1 ]; then
  echo "fake-ssh: missing host" >&2
  exit 2
fi
host="\$1"
shift
case "\$host" in
  replica-b) root="$DST_B" ;;
  replica-c) root="$DST_C" ;;
  replica-host) root="$DST" ;;
  *) echo "fake-ssh: unknown host \$host" >&2; exit 2 ;;
esac
if [ "\$#" -eq 0 ]; then
  echo "fake-ssh: missing command" >&2
  exit 2
fi
# Path resolution only: the sync script asks for the remote formula via printf.
# Do not match mkdir/mv paths that merely contain store.json.
cmd="\$*"
case "\$cmd" in
  printf*'omaseal/native/store.json'*)
    printf '%s\n' "\$root/store.json"
    exit 0
    ;;
esac
if [ -n "\${SHA256_LIE:-}" ]; then
  liebin="\$(dirname -- "\$0")/lie"
  mkdir -p "\$liebin"
  if [ ! -x "\$liebin/sha256sum" ]; then
    printf '%s\n' '#!/usr/bin/env bash' "echo \${SHA256_LIE}  \\"\\\$2\\"" > "\$liebin/sha256sum"
    printf '%s\n' '#!/usr/bin/env bash' "echo \${SHA256_LIE}  \\"\\\$3\\"" > "\$liebin/shasum"
    chmod +x "\$liebin/sha256sum" "\$liebin/shasum"
  fi
  PATH="\$liebin:\$PATH" eval "\$@"
else
  eval "\$@"
fi
SH
cat > "$BIN/scp" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
while [ "$#" -gt 0 ]; do
  case "$1" in
    --) shift; break ;;
    -o|-P|-F|-i|-c|-l) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
if [ "$#" -ne 2 ]; then
  echo "fake-scp: expected src dest, got: $*" >&2
  exit 2
fi
src=$1
dest=$2
dest="${dest#*:}"
cp -- "$src" "$dest"
SH
chmod +x "$BIN/ssh" "$BIN/scp"

# 8. three-stanza store → two hosts (primary + 2 replicas)
make_store "$SRC/store.json" 3 2
export OMASEAL_STORE="$SRC/store.json"
unset OMASEAL_REPLICA_PATH || true
export OMASEAL_REPLICA_HOSTS="replica-b, replica-c"
unset OMASEAL_REPLICA_HOST || true

before_b="$(hash_of "$DST_B/store.json")"
before_c="$(hash_of "$DST_C/store.json")"
set +e
three_dry="$("$SYNC" --dry-run 2>&1)"
three_dry_rc=$?
set -e
assert_eq "three-device dry-run exits 0" "$three_dry_rc" "0"
assert "three-device dry-run mentions 2 hosts" grep -q "hosts  2" <<<"$three_dry"
assert "three-device dry-run mentions min stanzas 3" grep -q "min stanzas 3" <<<"$three_dry"
assert_eq "three-device dry-run leaves dst-b unchanged" "$(hash_of "$DST_B/store.json")" "$before_b"
assert_eq "three-device dry-run leaves dst-c unchanged" "$(hash_of "$DST_C/store.json")" "$before_c"

set +e
"$SYNC" >/dev/null
three_rc=$?
set -e
assert_eq "three-device sync exits 0" "$three_rc" "0"
assert_eq "three-device: dst-b matches source" "$(hash_of "$DST_B/store.json")" "$(hash_of "$SRC/store.json")"
assert_eq "three-device: dst-c matches source" "$(hash_of "$DST_C/store.json")" "$(hash_of "$SRC/store.json")"
assert_eq "three-device: dst-b identity untouched" "$(hash_of "$DST_B/identity.age")" "$id_b_hash"
assert_eq "three-device: dst-c identity untouched" "$(hash_of "$DST_C/identity.age")" "$id_c_hash"
assert "three-device: recipients.json not on dst-b" \
  bash -c '[ ! -f "'"$DST_B"'/recipients.json" ]'
assert "three-device: recipients.json not on dst-c" \
  bash -c '[ ! -f "'"$DST_C"'/recipients.json" ]'

# 9. two-stanza store refused when syncing to two hosts (need ≥3)
make_store "$SRC/store.json" 2 1
keep_b="$(hash_of "$DST_B/store.json")"
keep_c="$(hash_of "$DST_C/store.json")"
set +e
short_out="$("$SYNC" 2>&1)"
short_rc=$?
set -e
assert "two-stanza vs two hosts exits non-zero" bash -c "[ $short_rc -ne 0 ]"
assert "two-stanza vs two hosts names stanza need" \
  output_has "$short_out" "need ≥3"
assert_eq "two-stanza refuse leaves dst-b" "$(hash_of "$DST_B/store.json")" "$keep_b"
assert_eq "two-stanza refuse leaves dst-c" "$(hash_of "$DST_C/store.json")" "$keep_c"

# 10. OMASEAL_REPLICA_HOSTS back-compat: single host via HOSTS still works
make_store "$SRC/store.json" 2 1
export OMASEAL_REPLICA_HOSTS="replica-host"
export OMASEAL_REPLICA_PATH="$DST/store.json"
printf '{"items":{"keep/me":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$DST/store.json"
set +e
"$SYNC" >/dev/null
hostsonly_rc=$?
set -e
assert_eq "HOSTS with one host exits 0" "$hostsonly_rc" "0"
assert_eq "HOSTS with one host updates dest" "$(hash_of "$DST/store.json")" "$(hash_of "$SRC/store.json")"

# 11. Engine format-2 store (items array) syncs to two hosts
make_store "$SRC/store.json" 3 2 2
unset OMASEAL_REPLICA_PATH || true
export OMASEAL_REPLICA_HOSTS="replica-b,replica-c"
printf '{"items":{"old/b":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$DST_B/store.json"
printf '{"items":{"old/c":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$DST_C/store.json"
set +e
"$SYNC" >/dev/null
fmt2_rc=$?
set -e
assert_eq "format-2 three-device sync exits 0" "$fmt2_rc" "0"
assert_eq "format-2: dst-b matches source" "$(hash_of "$DST_B/store.json")" "$(hash_of "$SRC/store.json")"
assert_eq "format-2: dst-c matches source" "$(hash_of "$DST_C/store.json")" "$(hash_of "$SRC/store.json")"
assert "format-2: dest is array items" \
  python3 - "$DST_B/store.json" <<'PY'
import json, sys
from pathlib import Path
doc = json.loads(Path(sys.argv[1]).read_text())
assert doc.get("format") == 2
assert isinstance(doc["items"], list) and len(doc["items"]) == 2
PY

# 12. Empty format-2 store is refused
printf '{"format":2,"items":[]}\n' > "$SRC/store.json"
chmod 600 "$SRC/store.json"
export OMASEAL_REPLICA_HOSTS="replica-host"
export OMASEAL_REPLICA_PATH="$DST/store.json"
printf '{"items":{"keep/me":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$DST/store.json"
keep_hash="$(hash_of "$DST/store.json")"
set +e
empty_out="$("$SYNC" 2>&1)"
empty_rc=$?
set -e
assert_eq "empty format-2 sync exits 1" "$empty_rc" "1"
assert "empty format-2 says why" output_has "$empty_out" "refusing to replace"
assert_eq "empty format-2 is not installed" "$(hash_of "$DST/store.json")" "$keep_hash"

# 13. One host path-resolve failure: other host still updated; overall exit 1
make_store "$SRC/store.json" 3 1 2
unset OMASEAL_REPLICA_PATH || true
export OMASEAL_REPLICA_HOSTS="replica-dead,replica-c"
# Fake ssh: replica-dead fails formula resolve; replica-c works.
cat > "$BIN/ssh" <<SH
#!/usr/bin/env bash
set -euo pipefail
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --) shift; break ;;
    -o|-l|-p|-F|-i|-w) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
host="\$1"; shift
case "\$host" in
  replica-dead)
    echo "fake-ssh: replica-dead unreachable" >&2
    exit 255
    ;;
  replica-c) root="$DST_C" ;;
  *) echo "fake-ssh: unknown host \$host" >&2; exit 2 ;;
esac
cmd="\$*"
case "\$cmd" in
  printf*'omaseal/native/store.json'*)
    printf '%s\n' "\$root/store.json"
    exit 0
    ;;
esac
eval "\$@"
SH
chmod +x "$BIN/ssh"
printf '{"items":{"old/c":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$DST_C/store.json"
keep_c_before="$(hash_of "$DST_C/store.json")"
set +e
partial_out="$("$SYNC" 2>&1)"
partial_rc=$?
set -e
assert "partial host failure exits non-zero" bash -c "[ $partial_rc -ne 0 ]"
assert_eq "healthy replica still updated" "$(hash_of "$DST_C/store.json")" "$(hash_of "$SRC/store.json")"
assert "partial failure mentions finished with errors" \
  output_has "$partial_out" "finished with errors"
# Sanity: we did change dst-c from the old keep value
assert "dst-c changed from pre-sync" bash -c "[ \"$(hash_of "$DST_C/store.json")\" != \"$keep_c_before\" ]"

# 14-15. format-2 purge tombstones and short history (engine Purge / rotateTo)
# Args: out_path — live item: 3-stanza ct, 1-stanza history; purged item:
# tomb, empty ct, no versions.
make_versioned_store() {
  python3 - "$1" <<'PY'
import base64, json, os, sys
from pathlib import Path

def ct(stanzas):
    lines = ["age-encryption.org/v1"]
    for _ in range(stanzas):
        lines += ["-> X25519 " + "A" * 43, "B" * 32]
    lines.append("--- DUMMYMAC")
    return base64.b64encode(("\n".join(lines) + "\n").encode() + b"\x00fake").decode()

doc = {"format": 2, "items": [
    {"key": "gone/acct", "ct": "", "created": 1, "updated": 2, "tomb": True, "last_v": 1},
    {"key": "live/acct", "ct": ct(3), "created": 1, "updated": 2,
     "versions": [{"v": 1, "ct": ct(1), "created": 1}, {"v": 2, "ct": ct(3), "created": 2}],
     "last_v": 2},
]}
out = Path(sys.argv[1])
out.write_text(json.dumps(doc) + "\n", encoding="utf-8")
os.chmod(out, 0o600)
PY
}
make_versioned_store "$SRC/store.json"
unset OMASEAL_REPLICA_PATH || true
# One host: min stanzas 2, so the 1-stanza history entry is short.
export OMASEAL_REPLICA_HOSTS="replica-c"
set +e
purge_out="$("$SYNC" 2>&1)"
purge_rc=$?
set -e
assert_eq "purged tombstone does not block sync" "$purge_rc" "0"
assert_eq "purged-store sync installs" "$(hash_of "$DST_C/store.json")" "$(hash_of "$SRC/store.json")"
assert "short history warns, does not block" \
  output_has "$purge_out" "historical version(s) have fewer than"

# 16. dry-run still exits non-zero when a host fails resolution
make_store "$SRC/store.json" 2 1 2
export OMASEAL_REPLICA_PATH="$DST_C/not-a-store.txt"
set +e
dry_fail_out="$("$SYNC" --dry-run 2>&1)"
dry_fail_rc=$?
set -e
assert "dry-run with a failing host exits non-zero" bash -c "[ $dry_fail_rc -ne 0 ]"
assert "dry-run failure names the bad path" output_has "$dry_fail_out" "must be a store.json"
unset OMASEAL_REPLICA_PATH || true

# 17. Overlapping syncs serialize on the local lock through remote install.
make_store "$tmpdir/store-v1.json" 2 1 2
make_store "$tmpdir/store-v2.json" 2 2 2
cp "$tmpdir/store-v1.json" "$SRC/store.json"
chmod 600 "$SRC/store.json"
LOCK_DST="$tmpdir/lock-dst"
mkdir -p "$LOCK_DST"
printf '{"items":{"old/lock":{"ct":"YQ==","created":0,"updated":0}}}\n' > "$LOCK_DST/store.json"
lock_old_hash="$(hash_of "$LOCK_DST/store.json")"
SSH_LOG="$tmpdir/lock-ssh.log"
PAUSED_FLAG="$tmpdir/lock-paused"
RELEASE_FLAG="$tmpdir/lock-release"
SECOND_STARTED="$tmpdir/lock-second-started"
: > "$SSH_LOG"
cat > "$BIN/ssh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
while [ "$#" -gt 0 ]; do
  case "$1" in
    --) shift; break ;;
    -o|-l|-p|-F|-i|-w) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
host="$1"; shift
printf '%s %s\n' "${SYNC_TAG:-unknown} $host" "$*" >> "$SSH_LOG"
if [ "${PAUSE_SHA:-0}" = "1" ] && printf '%s' "$*" | grep -q sha256sum && mkdir "$PAUSE_ONCE_DIR" 2>/dev/null; then
  : > "$PAUSED_FLAG"
  while [ ! -e "$RELEASE_FLAG" ]; do sleep 0.05; done
fi
eval "$@"
SH
chmod +x "$BIN/ssh"
cat > "$tmpdir/run-sync" <<'SH'
#!/usr/bin/env bash
: > "$STARTED_FLAG"
exec "$SYNC_PATH" "$@"
SH
chmod +x "$tmpdir/run-sync"
export OMASEAL_STORE="$SRC/store.json"
export OMASEAL_REPLICA_HOSTS="replica-c"
export OMASEAL_REPLICA_PATH="$LOCK_DST/store.json"
export SSH_LOG PAUSED_FLAG RELEASE_FLAG PAUSE_ONCE_DIR="$tmpdir/paused-once"
export SYNC_PATH="$SYNC"
SYNC_TAG=first PAUSE_SHA=1 "$SYNC" > "$tmpdir/first.out" 2>&1 &
lock_first_pid=$!
for _ in $(seq 1 100); do
  if [ -e "$PAUSED_FLAG" ]; then break; fi
  if ! kill -0 "$lock_first_pid" 2>/dev/null; then break; fi
  sleep 0.05
done
assert "first sync reaches remote hash before install" test -e "$PAUSED_FLAG"
if [ -e "$PAUSED_FLAG" ]; then
  cp "$tmpdir/store-v2.json" "$SRC/store.json"
  chmod 600 "$SRC/store.json"
  SYNC_TAG=second PAUSE_SHA=0 STARTED_FLAG="$SECOND_STARTED" "$tmpdir/run-sync" > "$tmpdir/second.out" 2>&1 &
  lock_second_pid=$!
  for _ in $(seq 1 100); do
    if [ -e "$SECOND_STARTED" ]; then break; fi
    sleep 0.05
  done
  assert "second sync process started" test -e "$SECOND_STARTED"
  sleep 0.4
  assert "second sync waits while first holds the lock" kill -0 "$lock_second_pid"
  assert "second sync makes no remote calls while waiting" bash -c "! grep -q '^second ' '$SSH_LOG'"
  assert_eq "replica store unchanged while first is paused" "$(hash_of "$LOCK_DST/store.json")" "$lock_old_hash"
fi
touch "$RELEASE_FLAG"
set +e
wait "$lock_first_pid"
first_rc=$?
lock_first_pid=""
if [ -n "$lock_second_pid" ]; then
  wait "$lock_second_pid"
  second_rc=$?
  lock_second_pid=""
else
  second_rc=1
fi
set -e
assert_eq "paused first sync succeeds" "$first_rc" "0"
assert_eq "waiting second sync succeeds" "$second_rc" "0"
assert_eq "newer sync installs after older transfer completes" \
  "$(hash_of "$LOCK_DST/store.json")" "$(hash_of "$tmpdir/store-v2.json")"
assert "lock file was not copied to replica" \
  bash -c "[ ! -e '$LOCK_DST/store.json.sync.lock' ]"

echo
echo "passed: $passes  failed: $failures"
if [ "$failures" -ne 0 ]; then
  exit 1
fi


