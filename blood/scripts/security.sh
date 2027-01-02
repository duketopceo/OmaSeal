#!/usr/bin/env bash
# Adversarial checks for the Blood CLI: sessions, wrong and missing keys,
# damaged store files, permissions, concurrency and secret leakage, compared
# with the Go CLI where both implement the behaviour.
# Every store, key and secret is made up and lives in a temporary directory.
set -uo pipefail
if [ "$(uname -s)" != Linux ]; then echo "security checks need Linux"; exit 1; fi
. "$(dirname "$0")/isolate.sh"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BLOOD="${BLOOD_BIN:-$HOME/.blood/bin/blood}"
if [ ! -x "$BLOOD" ]; then BLOOD="$(command -v blood)"; fi
GO_BIN="${GO_BIN:-$(command -v go || true)}"
if [ ! -x "$BLOOD" ] || [ ! -x "$GO_BIN" ]; then echo "FAIL: need blood and go"; exit 1; fi
if ! command -v strace >/dev/null; then echo "FAIL: need strace"; exit 1; fi

T="$(mktemp -d "${TMPDIR:-/tmp}/omaseal-security.XXXXXX")" || exit 1
trap 'chmod -R u+w "$T" 2>/dev/null; rm -rf "$T"' EXIT

(cd "$ROOT/blood" && "$BLOOD" build) || exit 1
"$GO_BIN" -C "$ROOT/engine" build -o "$T/omaseal-go" . || exit 1
B="$ROOT/blood/cli"
G="$T/omaseal-go"

export HOME="$T/home" XDG_STATE_HOME="$T/state" XDG_CONFIG_HOME="$T/config"
export XDG_RUNTIME_DIR="$T/run" TMPDIR="$T/tmp"
unset DBUS_SESSION_BUS_ADDRESS OMASEAL_REPLICA OMASEAL_PASSPHRASE
mkdir -p "$HOME" "$XDG_STATE_HOME" "$XDG_CONFIG_HOME/omaseal" "$XDG_RUNTIME_DIR" "$TMPDIR"
chmod 700 "$XDG_RUNTIME_DIR"
CONFIG="$XDG_CONFIG_HOME/omaseal/config.json"
echo '{"backend":"native"}' > "$CONFIG"

PASS='made-up-passphrase-MARKPASS'
S1='made-up-secret-MARKONE'
S2='made-up-secret-MARKTWO'
N="$XDG_STATE_HOME/omaseal/native"
ME="$(id -u)"
RUN="/dev/shm/omaseal-blood-$ME"
RUN_USER="/run/user/$ME/omaseal-blood"
GORUN="$XDG_RUNTIME_DIR/omaseal"

PASSED=0
FAILED=0
pass() { PASSED=$((PASSED + 1)); }
fail() { FAILED=$((FAILED + 1)); echo "FAIL: $*"; }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then pass; else fail "$name"; fi; }

# run <command...>: sets RC and OUT (stdout and stderr). Stdin is inherited.
run() {
  if declare -F "$1" >/dev/null; then OUT="$("$@" 2>&1)"; else OUT="$(timeout 60 "$@" 2>&1)"; fi
  RC=$?
}
# refused <name> <pattern> <command...>: a clean failure, never a crash.
refused() {
  local name="$1" pattern="$2"; shift 2
  run "$@" </dev/null
  if [ "$RC" -eq 1 ] && printf '%s' "$OUT" | grep -q -- "$pattern" && ! printf '%s' "$OUT" | grep -q 'MARK\(ONE\|TWO\|PASS\)'; then
    pass
  else
    fail "$name (rc=$RC: $(printf '%s' "$OUT" | head -c 200))"
  fi
}
returns() {
  local name="$1" want="$2"; shift 2
  run "$@" </dev/null
  if [ "$RC" -eq 0 ] && printf '%s' "$OUT" | grep -q -- "$want"; then pass; else fail "$name (rc=$RC: $(printf '%s' "$OUT" | head -c 200))"; fi
}
# A failed unlock is counted: many checks expect a refusal, which a missing
# session would satisfy without proving anything.
unlock() { printf '%s\n' "$PASS" | "$B" agent unlock --passphrase-stdin >/dev/null 2>&1 || { fail "unlock"; return 1; }; }
go_unlock() { printf '%s\n' "$PASS" | "$G" agent unlock --passphrase-stdin >/dev/null 2>&1 || { fail "go unlock"; return 1; }; }
mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }
session_files() { find "$RUN" "$GORUN" -type f \( -name '*native-session*' -o -name 'session-start*' \) 2>/dev/null; }

echo "== creation and permissions =="
# A loose umask must not leave any directory or file open to others.
(umask 000; OMASEAL_PASSPHRASE="$PASS" "$B" init >/dev/null) || fail "init"
(umask 000; printf '%s' "$S1" | "$B" set svc a >/dev/null) || fail "set a"
printf '%s' "$S2" | "$B" set svc b >/dev/null || fail "set b"
(umask 000; unlock) || fail "unlock under a loose umask"
for d in "$XDG_STATE_HOME/omaseal" "$N" "$RUN"; do check "dir 700: ${d#"$T"}" test "$(mode "$d")" = 700; done
while IFS= read -r f; do
  check "file 600: ${f#"$T"}" test "$(mode "$f")" = 600
done < <(find "$N" "$RUN" -type f)
refused "init twice" already_initialized env "OMASEAL_PASSPHRASE=$PASS" "$B" init

echo "== lock, unlock, expiry =="
returns "unlocked get (blood)" "$S1" "$B" get svc a
go_unlock
returns "unlocked get (go)" "$S1" "$G" get svc a
"$B" agent lock >/dev/null || fail "lock"
"$G" agent lock >/dev/null 2>&1 || fail "go lock"
refused "locked get (blood)" passphrase_required "$B" get svc a
refused "locked get (go)" locked "$G" get svc a
check "lock removes session files" test -z "$(session_files)"

for x in "$B" "$G"; do
  run "$x" agent unlock --passphrase-stdin <<<"wrong-MARKPASS"
  check "wrong passphrase refused: ${x##*/}" test "$RC" -eq 1
  check "wrong passphrase not echoed: ${x##*/}" bash -c '! grep -q MARKPASS <<<"$1"' _ "$OUT"
  run "$x" agent unlock --passphrase-stdin <<<""
  check "empty passphrase refused: ${x##*/}" test "$RC" -eq 1
done
check "refused unlocks leave no session" test -z "$(session_files)"

set_expiry() {
  local f
  for f in "$RUN/native-session.json" "$GORUN/native-session.json"; do
    [ -e "$f" ] || continue
    sed "s/\"expires\":[0-9-]*/\"expires\":$1/" "$f" > "$f.new" && chmod 600 "$f.new" && mv "$f.new" "$f"
  done
}
unlock; go_unlock; set_expiry 1
refused "expired session (blood)" passphrase_required "$B" get svc a
refused "expired session (go)" locked "$G" get svc a
check "blood removes an expired session" test ! -e "$RUN/native-session.json"
"$G" agent lock >/dev/null 2>&1
for when in 99999999999 9223372036854775807 -9223372036854775808; do
  unlock; set_expiry "$when"
  refused "out-of-range expiry $when" passphrase_required "$B" get svc a
  run "$B" agent status
  check "status survives expiry $when (rc=$RC)" test "$RC" -eq 0
done
unlock; : > "$RUN/native-session.json"
refused "empty session file" passphrase_required "$B" get svc a
unlock; printf '{"key":"x","expires":' > "$RUN/native-session.json"
refused "truncated session file" passphrase_required "$B" get svc a

echo "== runtime directory =="
"$B" agent lock >/dev/null
rm -rf "$RUN"; mkdir "$T/elsewhere"; chmod 777 "$T/elsewhere"; ln -s "$T/elsewhere" "$RUN"
run "$B" agent unlock --passphrase-stdin <<<"$PASS"
check "symlinked runtime dir refused (rc=$RC)" bash -c '[ "$1" -eq 1 ] && grep -q unsafe_runtime_dir <<<"$2"' _ "$RC" "$OUT"
check "nothing written through the symlink" test -z "$(ls -A "$T/elsewhere")"
check "symlink target mode untouched" test "$(mode "$T/elsewhere")" = 777
rm "$RUN"; : > "$RUN"
run "$B" agent unlock --passphrase-stdin <<<"$PASS"
check "runtime dir that is a file refused" test "$RC" -eq 1
rm "$RUN"

unlock; chmod 777 "$RUN"
refused "writable runtime dir: get" passphrase_required "$B" get svc a
run "$B" agent unlock --passphrase-stdin <<<"$PASS"
check "writable runtime dir: unlock refused" bash -c '[ "$1" -eq 1 ] && grep -q unsafe_runtime_dir <<<"$2"' _ "$RC" "$OUT"
refused "writable runtime dir: lock says so" unsafe_runtime_dir "$B" agent lock
check "writable runtime dir: lock still removes the session" test -z "$(session_files)"
chmod 700 "$RUN"

# A directory another user created first: in this namespace root's are. One we
# can look into and one we cannot. Both commands fail and name the path.
mkdir -p -m 700 "$RUN"
for theirs in /etc/ssl /root; do
  for cmd in "unlock --passphrase-stdin" lock; do
    run with_bind "$theirs" "$RUN" "$B" agent $cmd <<<"$PASS"
    check "$cmd refuses a directory like $theirs made by another user (rc=$RC: $OUT)" \
      bash -c '[ "$1" -eq 1 ] && grep -q "unsafe_runtime_dir.*$3 " <<<"$2" && ! grep -q "^ok " <<<"$2"' _ "$RC" "$OUT" "$RUN"
  done
done
rm -rf "$RUN"; ln -s "$T/nowhere" "$RUN"
for cmd in "unlock --passphrase-stdin" lock; do
  run "$B" agent $cmd <<<"$PASS"
  check "$cmd names a dangling symlink in the way (rc=$RC: $OUT)" bash -c '[ "$1" -eq 1 ] && grep -q "$3" <<<"$2"' _ "$RC" "$OUT" "$RUN"
done
rm "$RUN"

echo "== session location =="
unlock
env -u XDG_RUNTIME_DIR TMPDIR="$T/othertmp" "$B" agent lock >/dev/null
refused "lock from a shell without XDG_RUNTIME_DIR" passphrase_required "$B" get svc a
mkdir -p "$T/othertmp"
printf '%s\n' "$PASS" | env -u XDG_RUNTIME_DIR TMPDIR="$T/othertmp" "$B" agent unlock --passphrase-stdin >/dev/null
returns "a session is found from any environment" "$S1" "$B" get svc a
"$B" agent lock >/dev/null
refused "lock after unlock from another environment" passphrase_required env -u XDG_RUNTIME_DIR TMPDIR="$T/othertmp" "$B" get svc a

old_dirs=("$XDG_RUNTIME_DIR/omaseal-blood" "$TMPDIR/omaseal-blood-$ME" "$TMPDIR/omaseal-blood"
  "$HOME/.run/omaseal-blood" "/tmp/omaseal-blood-$ME" "$RUN_USER" "$RUN")
for d in "${old_dirs[@]}"; do
  mkdir -p -m 700 "$d"
  : > "$d/native-session.json"; : > "$d/native-session.age"; : > "$d/session-start"
  : > "$d/native-session.json.tmp-0a1b"; : > "$d/session-start.tmp-0a1b"
  : > "$d/.native-session.json.tmp-0a1b.blood-tmp-1-2"
  : > "$d/unrelated"; : > "$d/native-session.json.bak"
done
"$B" agent lock >/dev/null || fail "lock with leftovers"
for d in "${old_dirs[@]}"; do
  left="$(cd "$d" && ls -A | grep -v '^session.lock$' | sort | tr '\n' ' ')"
  check "lock clears ${d#"$T"}, keeps other files ($left)" test "$left" = "native-session.json.bak unrelated "
  rm -rf "$d"
done
mkdir -p "$T/notmine"; : > "$T/notmine/session-start"; ln -s "$T/notmine" "$XDG_RUNTIME_DIR/omaseal-blood"
"$B" agent lock >/dev/null || fail "lock beside a symlinked directory"
check "lock does not delete through a symlink" test -e "$T/notmine/session-start"
rm "$XDG_RUNTIME_DIR/omaseal-blood"

echo "== old locations that cannot be cleared =="
locked_dir="/tmp/omaseal-blood-$ME"; later="$HOME/.run/omaseal-blood"
for bad in 500 000; do
  mkdir -p -m 700 "$locked_dir" "$later"
  : > "$locked_dir/session-start"; : > "$later/session-start"
  chmod "$bad" "$locked_dir"
  refused "lock reports an old directory with mode $bad" io_error "$B" agent lock
  check "lock goes on past a directory with mode $bad" test ! -e "$later/session-start"
  chmod 700 "$locked_dir"; rm -rf "$locked_dir" "$later"
done

# A path that cannot be examined is not the same as one that is not there.
mkdir -p "$T/blocked/tmp/omaseal-blood"; : > "$T/blocked/tmp/omaseal-blood/session-start"
chmod 000 "$T/blocked"
refused "lock reports a location it cannot examine" io_error env "TMPDIR=$T/blocked/tmp" "$B" agent lock
chmod 700 "$T/blocked"; rm -rf "$T/blocked"
returns "a location that is not there is not an error" "" env "TMPDIR=$T/absent" "$B" agent lock

echo "== harness isolation =="
# This /tmp is already the throwaway one, so the decoy is too. A harness started
# from here with TMPDIR elsewhere must not be able to see it.
mkdir -p -m 700 "/tmp/omaseal-blood-$ME"; : > "/tmp/omaseal-blood-$ME/native-session.json"
PROBE="$(mktemp -d "$ROOT/blood/.tmpdir-check.XXXXXX")"
printf '. "%s"\ntest ! -e "/tmp/omaseal-blood-%s/native-session.json"\n' \
  "$ROOT/blood/scripts/isolate.sh" "$ME" > "$PROBE/probe.sh"
check "/tmp is hidden when TMPDIR is elsewhere" env -u OMASEAL_ISOLATED "TMPDIR=$PROBE" bash "$PROBE/probe.sh"
check "the decoy survives" test -e "/tmp/omaseal-blood-$ME/native-session.json"
rm -rf "$PROBE" "/tmp/omaseal-blood-$ME"

echo "== memory-backed storage and clock =="
unlock; mkdir "$T/saved"
cp -p "$RUN/native-session.json" "$RUN/session-start" "$T/saved/" || fail "save the session"
"$B" agent lock >/dev/null
DISK="$(mktemp -d "$ROOT/blood/.disk-check.XXXXXX")"
run with_bind "$DISK" /dev/shm "$B" agent unlock --passphrase-stdin <<<"$PASS"
check "no session is created on disk (rc=$RC)" bash -c '[ "$1" -eq 1 ] && grep -q runtime_dir_not_memory <<<"$2"' _ "$RC" "$OUT"
check "no session file on disk" test ! -e "$DISK/omaseal-blood-$ME/native-session.json"
mkdir -p -m 700 "$DISK/omaseal-blood-$ME"
cp -p "$T/saved/native-session.json" "$T/saved/session-start" "$DISK/omaseal-blood-$ME/" || fail "plant the session on disk"
refused "a session found on disk is not used" passphrase_required with_bind "$DISK" /dev/shm "$B" get svc a
rm -rf "$DISK" "$T/saved"

# Rewritten without a newline, as the CLI writes it.
set_start() { printf '%s' "$1" > "$RUN/session-start"; }
unlock; set_start "$(cat "$RUN/session-start")"
returns "control: a rewritten start is still accepted" "$S1" "$B" get svc a
unlock; set_start "$(($(date +%s) + 600))"
refused "clock earlier than the unlock" passphrase_required "$B" get svc a
unlock; rm "$RUN/session-start"
refused "session without a recorded start" passphrase_required "$B" get svc a
unlock; set_start "$(($(date +%s) - 800))"
refused "expiry more than a lifetime after the start" passphrase_required "$B" get svc a
"$B" agent lock >/dev/null

echo "== lock during an unlock =="
"$B" agent unlock --passphrase-stdin <<<"$PASS" >/dev/null 2>&1 &
unlocking=$!
sleep 0.15
"$B" agent lock >/dev/null || fail "lock during unlock"
wait "$unlocking" || fail "unlock during lock"
refused "lock cancels an unlock already running" passphrase_required "$B" get svc a

# /run/user/<uid> appearing while an unlock runs must not give lock a different
# lock file from the one the unlock holds.
rm -rf "/run/user/$ME"
"$B" agent unlock --passphrase-stdin <<<"$PASS" >/dev/null 2>&1 &
unlocking=$!
sleep 0.15
mkdir -m 700 "/run/user/$ME"
"$B" agent lock >/dev/null || fail "lock while /run/user appears"
wait "$unlocking" || fail "unlock while /run/user appears"
refused "lock cancels an unlock when /run/user appears meanwhile" passphrase_required "$B" get svc a
check "and leaves no session in either place" test -z "$(find "$RUN" "$RUN_USER" -type f ! -name session.lock 2>/dev/null)"

echo "== private key files =="
# The rename is held open so the file can be looked at as soon as it exists.
: > "$T/replaced.key"; chmod 644 "$T/replaced.key"
timeout 60 strace -f -qq -o "$T/strace" -e trace=rename,renameat,renameat2 \
  -e inject=rename,renameat,renameat2:delay_exit=1000000 \
  "$B" age-keygen "$T/replaced.key" "$T/replaced.pub" >/dev/null 2>&1 &
writing=$!
seen=""
while kill -0 "$writing" 2>/dev/null; do
  if [ -s "$T/replaced.key" ]; then seen="$seen$(mode "$T/replaced.key") "; fi
  sleep 0.05
done
check "age-keygen under strace succeeds" wait "$writing"
check "the new key was looked at while being written" test -n "$seen"
check "a replaced key file is never readable by others" bash -c '! tr " " "\n" <<<"$1" | grep -qv "^\(600\)\?$"' _ "$seen"
rm -f "$T/replaced.key" "$T/replaced.pub" "$T/strace"

echo "== scrypt work factor =="
printf 'work-factor' > "$T/wf.plain"
OMASEAL_PASSPHRASE="$PASS" "$B" age-encrypt-scrypt 19 "$T/wf.plain" "$T/wf.19" >/dev/null || fail "encrypt at 19"
run env "OMASEAL_PASSPHRASE=$PASS" "$B" age-decrypt-scrypt "$T/wf.19" "$T/wf.out"
check "the highest supported work factor round-trips" cmp -s "$T/wf.plain" "$T/wf.out"
OMASEAL_PASSPHRASE="$PASS" "$B" age-encrypt-scrypt 10 "$T/wf.plain" "$T/wf.10" >/dev/null || fail "encrypt at 10"
for n in 20 22 40; do
  LC_ALL=C sed "2s/ 10\$/ $n/" "$T/wf.10" > "$T/wf.high"
  refused "work factor $n is refused by name" 'supported maximum of 19' env "OMASEAL_PASSPHRASE=$PASS" "$B" age-decrypt-scrypt "$T/wf.high" "$T/wf.out"
done
refused "encrypting above the maximum says so" 'maximum is 19' env "OMASEAL_PASSPHRASE=$PASS" "$B" age-encrypt-scrypt 20 "$T/wf.plain" "$T/wf.20"
rm -f "$T"/wf.*

echo "== core dumps =="
if ulimit -c unlimited 2>/dev/null; then
  "$B" agent unlock --passphrase-stdin <<<"$PASS" >/dev/null 2>&1 &
  unlocking=$!
  sleep 0.15
  limit="$(awk '/^Max core file size/ {print $5, $6}' "/proc/$unlocking/limits")"
  wait "$unlocking" || fail "unlock during the core limit check"
  check "core dumps disabled while the key is in memory ($limit)" test "$limit" = "0 0"
  ulimit -S -c 0
  "$B" agent lock >/dev/null
else
  echo "SKIP: core limit cannot be raised here"
fi
refused "multi-byte reference does not crash" 'invalid_name\|not_found' "$B" get 'aaaaaaaaaé/b'
refused "multi-byte single reference does not crash" invalid_name "$B" get 'aaaaaaaaaé'

echo "== damaged and hostile store files =="
cp -a "$N" "$T/pristine"
reset() { "$B" agent lock >/dev/null 2>&1; rm -rf "$N"; cp -a "$T/pristine" "$N"; unlock; }
# damaged <name> <pattern> <store.json content>: get, list and set all refuse
# and the file is left exactly as it was.
damaged() {
  local name="$1" pattern="$2" content="$3"
  reset
  printf '%s' "$content" > "$N/store.json"
  cp "$N/store.json" "$T/before"
  refused "$name: get" "$pattern" "$B" get svc a
  refused "$name: list" "$pattern" "$B" list
  run "$B" set svc c <<<"new"
  check "$name: set refused (rc=$RC)" test "$RC" -eq 1
  check "$name: file untouched" cmp -s "$N/store.json" "$T/before"
}
rec() { printf '{"key":"%s","ct":"eA==","created":%s,"updated":1}' "$1" "${2:-1}"; }
damaged "truncated" bad_store "$(head -c 100 "$T/pristine/store.json")"
damaged "not json" bad_store 'not json'
damaged "trailing junk" bad_store "$(cat "$T/pristine/store.json")junk"
damaged "array root" bad_store '[]'
damaged "string root" bad_store '"x"'
damaged "null root" bad_store 'null'
damaged "items not an array" bad_store '{"format":2,"items":"x"}'
damaged "unknown format" bad_store '{"format":3,"items":[]}'
damaged "record without key" bad_store '{"format":2,"items":[{"ct":"x"}]}'
damaged "duplicate key" bad_store "{\"format\":2,\"items\":[$(rec svc/a),$(rec svc/a)]}"
damaged "huge timestamp" bad_store "{\"format\":2,\"items\":[$(rec svc/a 9223372036854775807)]}"
damaged "negative timestamp" bad_store "{\"format\":2,\"items\":[$(rec svc/a -5)]}"

reset
printf '{"format":2,"items":[{"key":"svc/a","ct":"eA==","created":1,"updated":1,"versions":[{"v":18446744073709551615,"ct":"eA==","created":1}]}]}' > "$N/store.json"
run "$B" set svc a <<<"new"
check "maximum version number does not crash set (rc=$RC)" test "$RC" -eq 1

reset
python3 -I - "$N/store.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
i = d["items"]
i[0]["ct"], i[1]["ct"] = i[1]["ct"], i[0]["ct"]
json.dump(d, open(sys.argv[1], "w"))
PY
refused "swapped ciphertexts (blood)" tampered "$B" get svc a
go_unlock
refused "swapped ciphertexts (go)" tamper "$G" get svc a
reset; sed 's/"ct":"\(....\)/"ct":"AAAA/g' "$T/pristine/store.json" > "$N/store.json"
refused "altered ciphertext" 'decrypt_failed\|age' "$B" get svc a

echo "== wrong and missing keys =="
reset; "$B" agent lock >/dev/null
LC_ALL=C sed '2s/ 18$/ 22/' "$T/pristine/identity.age" > "$N/identity.age"
refused "an identity above the work factor limit is not called a wrong passphrase" 'supported maximum of 19' env "OMASEAL_PASSPHRASE=$PASS" "$B" get svc a
reset; "$B" agent lock >/dev/null
head -c 60 "$T/pristine/identity.age" > "$N/identity.age"
run "$B" agent unlock --passphrase-stdin <<<"$PASS"
check "truncated identity.age cannot unlock" test "$RC" -eq 1
reset; "$B" agent lock >/dev/null; rm "$N/identity.age"
refused "missing identity.age: get" store_uninitialized env "OMASEAL_PASSPHRASE=$PASS" "$B" get svc a
run env "OMASEAL_PASSPHRASE=$PASS" "$B" set svc c <<<"new"
check "missing identity.age: set refused (rc=$RC)" test "$RC" -eq 1
refused "missing identity.age: init" identity_missing env "OMASEAL_PASSPHRASE=$PASS" "$B" init
check "no replacement identity written" test ! -e "$N/identity.age"
check "identity.pub unchanged" cmp -s "$N/identity.pub" "$T/pristine/identity.pub"
rm "$N/identity.pub"
refused "both identity files missing, data present" identity_missing env "OMASEAL_PASSPHRASE=$PASS" "$B" init
reset; "$B" agent lock >/dev/null; rm "$N/identity.pub"
run env "OMASEAL_PASSPHRASE=wrong" "$B" set svc c <<<"new"
check "missing identity.pub: wrong passphrase refused" test "$RC" -eq 1
check "missing identity.pub: wrong passphrase writes none" test ! -e "$N/identity.pub"
reset; echo garbage > "$N/identity.pub"
run "$B" set svc c <<<"new"
check "bad identity.pub refused" test "$RC" -eq 1
reset; echo garbage > "$N/recipients.json"
run "$B" set svc c <<<"new"
check "bad recipients.json refused" test "$RC" -eq 1

echo "== replica config fails closed =="
for cfg in '{"replica":true}' '{"replica":true' '{"replica":"true"}' '[]'; do
  reset; printf '%s' "$cfg" > "$CONFIG"
  run "$B" set svc c <<<"new"
  check "config $cfg: set refused (rc=$RC)" bash -c '[ "$1" -eq 1 ] && grep -q replica_read_only <<<"$2"' _ "$RC" "$OUT"
done
echo '{"backend":"native"}' > "$CONFIG"

for v in 1 ' 1' 'true ' $'true\n' YES; do
  reset
  refused "OMASEAL_REPLICA=$(printf %q "$v"): del" replica_read_only env "OMASEAL_REPLICA=$v" "$B" del svc a
done
reset
refused "OMASEAL_REPLICA: purge" replica_read_only env OMASEAL_REPLICA=1 "$B" purge svc a
run env OMASEAL_REPLICA=1 "$B" set svc c <<<"new"
check "OMASEAL_REPLICA: set refused" test "$RC" -eq 1
check "replica left the store untouched" cmp -s "$N/store.json" "$T/pristine/store.json"
for cfg in '{"Replica":true}' '{"REPLICA":true}' '{"replica":false,"Replica":true}'; do
  reset; printf '%s' "$cfg" > "$CONFIG"
  refused "config $cfg: del" replica_read_only "$B" del svc a
  refused "config $cfg: purge" replica_read_only "$B" purge svc a
done
echo '{"backend":"native"}' > "$CONFIG"

echo "== recipients are read-only =="
reset
run "$B" age-keygen "$T/extra.key" "$T/extra.pub"
check "a key for the recipient checks (rc=$RC)" test "$RC" -eq 0
extra="$(cat "$T/extra.pub")"
refused "recipients add is unsupported" 'not supported' "$B" recipients add "$extra" --name other
check "recipients add writes nothing" test ! -e "$N/recipients.json"
printf '{"recipients":[{"name":"other","pubkey":"%s"}]}' "$extra" > "$N/recipients.json"
cp "$N/recipients.json" "$T/recips"
refused "recipients rm is unsupported" 'not supported' "$B" recipients rm other
refused "rm says listed entries stay in effect" 'still encrypted to; remove them with the Go' "$B" recipients rm other
check "recipients rm writes nothing" cmp -s "$N/recipients.json" "$T/recips"
returns "recipients list still works" other "$B" recipients list
returns "recipients local still works" age1 "$B" recipients local
rm "$T/extra.key"

echo "== a session belongs to one store =="
reset
printf '%s' 'made-up-secret-MARKONE-v2' | "$B" set svc a >/dev/null || fail "second version of a"
unlock
PASS_B='made-up-other-passphrase-MARKPASS'
S_B='made-up-other-secret-MARKTWO'
SB="$T/state-b"
in_b() { env "XDG_STATE_HOME=$SB" "$@"; }
in_b env "OMASEAL_PASSPHRASE=$PASS_B" "$B" init >/dev/null || fail "init b"
printf '%s' "$S_B" | in_b env "OMASEAL_PASSPHRASE=$PASS_B" "$B" set svc a >/dev/null || fail "set b"
session_sum() { sha256sum "$RUN/native-session.json" 2>/dev/null; }
before="$(session_sum)"
returns "other store: get falls back to its passphrase" "$S_B" in_b env "OMASEAL_PASSPHRASE=$PASS_B" "$B" get svc a
returns "other store: get --version falls back" "$S_B" in_b env "OMASEAL_PASSPHRASE=$PASS_B" "$B" get --version 1 svc a
returns "other store: getver falls back" "$S_B" in_b env "OMASEAL_PASSPHRASE=$PASS_B" "$B" getver 1 svc a
returns "other store as a replica: get falls back" "$S_B" in_b env OMASEAL_REPLICA=1 "OMASEAL_PASSPHRASE=$PASS_B" "$B" get svc a
refused "other store without a passphrase: get" passphrase_required in_b "$B" get svc a
refused "other store without a passphrase: history get" passphrase_required in_b "$B" get --version 1 svc a
returns "other store: status is inactive" '"session_active":false' in_b "$B" agent status --json
check "the other store leaves the session as it was" test "$(session_sum)" = "$before"
returns "the session still serves its own store" MARKONE-v2 "$B" get svc a
returns "and still reports on it" '"session_active":true' "$B" agent status --json

# The same store under another spelling is the same store.
ln -s "$XDG_STATE_HOME" "$T/state-link"
returns "a symlinked state directory is the same store" MARKONE-v2 env "XDG_STATE_HOME=$T/state-link/." "$B" get svc a
# A copy is another store, even with the same identity.
mkdir -p "$T/state-copy/omaseal"; cp -a "$N" "$T/state-copy/omaseal/native"
refused "a copy at another path" passphrase_required env "XDG_STATE_HOME=$T/state-copy" "$B" get svc a
# So is a copy put where the unlocked store was.
mv "$N" "$T/moved-away"; cp -a "$T/moved-away" "$N"
refused "a store replaced by a copy at the same path" passphrase_required "$B" get svc a
rm -rf "$N"; mv "$T/moved-away" "$N"
returns "the original, back in place, is served again" MARKONE-v2 "$B" get svc a
# And another identity inside the same directory.
cp -p "$N/identity.age" "$T/identity.a"
cp "$SB/omaseal/native/identity.age" "$N/identity.age"
refused "another identity in the same directory" passphrase_required "$B" get svc a
cp -p "$T/identity.a" "$N/identity.age"

# A session written by an earlier build names no store.
sed 's/,"store":"[^"]*"//' "$RUN/native-session.json" > "$T/old-session"
cat "$T/old-session" > "$RUN/native-session.json"
refused "a session that names no store is not used" passphrase_required "$B" get svc a
returns "nor reported" '"session_active":false' "$B" agent status --json
check "nor deleted" cmp -s "$RUN/native-session.json" "$T/old-session"
unlock
returns "unlocking again replaces it" MARKONE-v2 "$B" get svc a
in_b "$B" agent lock >/dev/null || fail "lock from the other store"
check "lock clears the session whichever store is configured" test ! -e "$RUN/native-session.json"
rm -rf "$SB" "$T/state-link" "$T/state-copy" "$T/identity.a" "$T/old-session"

echo "== end of options =="
reset
for svc in --version --json -svc --; do
  printf 'made-up-secret-MARKONE-%s' "$svc" | "$B" set "$svc" acct >/dev/null || fail "set service $svc"
  returns "get -- $svc" "MARKONE-$svc" "$B" get -- "$svc" acct
  returns "get --version 1 -- $svc" "MARKONE-$svc" "$B" get --version 1 -- "$svc" acct
  returns "list -- $svc" "^${svc}[[:space:]]acct" "$B" list -- "$svc"
  returns "list --json -- $svc" "\"service\":\"$svc\"" "$B" list --json -- "$svc"
  returns "URI for $svc" "MARKONE-$svc" "$B" get "omaseal://$svc/acct"
done
returns "get -- URI" MARKONE--svc "$B" get -- omaseal://-svc/acct
printf 'made-up-secret-MARKTWO-dash' | "$B" set svc -- >/dev/null || fail "set account --"
returns "an account called -- needs no marker" MARKTWO-dash "$B" get svc --
returns "nor with a version" MARKTWO-dash "$B" get --version 1 svc --
returns "a bare -- lists everything" '^svc[[:space:]]' "$B" list --
refused "a second -- is not a marker" 'want <service> <account>' "$B" get -- -- -svc acct
refused "options are not read after --" 'want <service> <account>' "$B" get -- --version 1 svc a
refused "list takes one service after --" 'at most one service' "$B" list -- svc --json
refused "unknown list flag before --" 'unknown list flag' "$B" list -svc

echo "== lock removal failure =="
reset; chmod 500 "$RUN"
refused "lock reports files it cannot remove" io_error "$B" agent lock
chmod 700 "$RUN"

echo "== concurrent use =="
reset
pids=()
for i in $(seq 1 16); do
  "$B" set many "b$i" <<<"v$i" >/dev/null 2>&1 & pids+=($!)
  "$G" set many "g$i" <<<"v$i" >/dev/null 2>&1 & pids+=($!)
  "$B" set many same <<<"v$i" >/dev/null 2>&1 & pids+=($!)
  "$B" get svc a >/dev/null 2>>"$T/read-errors" & pids+=($!)
done
bad=0; for p in "${pids[@]}"; do wait "$p" || bad=$((bad + 1)); done
check "concurrent blood and go writers and readers all succeed ($bad failed)" test "$bad" -eq 0
for i in $(seq 1 16); do
  [ "$("$B" get many "b$i" 2>/dev/null)" = "v$i" ] && [ "$("$B" get many "g$i" 2>/dev/null)" = "v$i" ] || bad=$((bad + 1))
done
check "no write was lost" test "$bad" -eq 0
check "16 versions of one key" test "$("$B" history many same | grep -c ' v[0-9]')" -eq 16
pids=()
for i in $(seq 1 8); do
  unlock & pids+=($!)
  "$B" agent lock >/dev/null 2>>"$T/race-errors" & pids+=($!)
  "$B" agent status >/dev/null 2>>"$T/race-errors" & pids+=($!)
done
bad=0; for p in "${pids[@]}"; do wait "$p" || bad=$((bad + 1)); done
check "concurrent unlock, lock and status all succeed ($bad failed)" test "$bad" -eq 0
"$B" agent lock >/dev/null
check "a final lock leaves no session" test -z "$(find "$RUN" -type f ! -name session.lock)"
# Interrupted writers must leave a readable store.
for delay in 0.005 0.01 0.02 0.05 0.1; do
  head -c 2000000 /dev/zero | tr '\0' z | timeout -s KILL "$delay" "$B" set svc kill >/dev/null 2>&1
  check "store readable after SIGKILL at ${delay}s" "$B" list
done

echo "== leaks =="
reset
if [ -d /proc/self ]; then
  : > "$T/argv"
  ( while [ ! -e "$T/stop" ]; do cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\0' '\n' | grep -a 'MARK\(ONE\|TWO\|PASS\)' >> "$T/argv"; done ) &
  watcher=$!
  # Positive control: the watcher must see a marker that really is in argv.
  bash -c 'sleep 1; :' MARKPASS-control
  for i in 1 2 3; do unlock; printf '%s' "$S1" | "$B" set svc a >/dev/null; "$B" get svc a >/dev/null; done
  touch "$T/stop"; wait "$watcher"
  check "argument watcher works" grep -q MARKPASS-control "$T/argv"
  check "no secret or passphrase in process arguments" test -z "$(grep -v MARKPASS-control "$T/argv")"
  rm -f "$T/argv" "$T/stop"
fi
refused "bad name does not echo the secret" invalid_name "$B" set 'bad name' x
run "$B" set 'bad name' x <<<"$S1"
check "rejected set does not echo stdin" bash -c '! grep -q MARKONE <<<"$1"' _ "$OUT"
run "$B" agent status --json
check "status prints no key material" bash -c '! grep -q "AGE-SECRET\|MARK" <<<"$1"' _ "$OUT"
# Plaintext secrets and the passphrase appear in no file anywhere.
leaks="$(grep -rlaI 'MARK\(ONE\|TWO\|PASS\)' "$T" 2>/dev/null | grep -v '/omaseal-go$')"
check "no plaintext on disk ($leaks)" test -z "$leaks"
keys="$(grep -rla 'AGE-SECRET-KEY-' "$XDG_STATE_HOME" "$XDG_CONFIG_HOME" "$HOME" "$TMPDIR" 2>/dev/null)"
check "no secret key outside the runtime dir ($keys)" test -z "$keys"
check "no temporary files left" test -z "$(find "$N" "$RUN" "$TMPDIR" -name '*tmp*' -type f)"
if [ -w /dev/full ]; then
  "$B" get svc a >/dev/full 2>/dev/null
  check "failed secret write is reported" test $? -eq 1
fi
"$B" agent lock >/dev/null

echo "security checks: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
