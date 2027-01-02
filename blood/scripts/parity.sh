#!/usr/bin/env bash
# Builds both implementations in a temporary directory and executes bounded
# cross-language age and native-store interoperability checks.
# All keys, passphrases, and stores are ephemeral and isolated.
set -euo pipefail
. "$(dirname "$0")/isolate.sh"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BLOOD="${BLOOD_BIN:-$HOME/.blood/bin/blood}"
if [ ! -x "$BLOOD" ]; then BLOOD="$(command -v blood)"; fi
GO_BIN="${GO_BIN:-$(command -v go || true)}"
if [ -z "$GO_BIN" ] || [ ! -x "$GO_BIN" ]; then
  GO_BIN="$(find "$HOME/.local/share/mise/installs/go" -maxdepth 3 -type f -name go 2>/dev/null | sort | tail -1 || true)"
fi
if [ ! -x "$BLOOD" ]; then echo "FAIL: blood compiler not found"; exit 1; fi
if [ ! -x "$GO_BIN" ]; then echo "FAIL: go toolchain not found"; exit 1; fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/omaseal-parity.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT
# `agent lock` also clears old locations under TMPDIR: keep it in the sandbox.
export TMPDIR="$TMP/tmp"; mkdir -p "$TMPDIR"

REAL_HOME="${HOME}"
PASS='ephemeral-parity-passphrase'
export XDG_STATE_HOME="$TMP/state"
export XDG_CONFIG_HOME="$TMP/config"
export XDG_RUNTIME_DIR="$TMP/run"
export HOME="$TMP/home"
export OMASEAL_PASSPHRASE="$PASS"
mkdir -p "$XDG_STATE_HOME" "$XDG_CONFIG_HOME/omaseal" "$XDG_RUNTIME_DIR" "$HOME"
# Go defaults to the desktop keyring on Linux; every check here is native.
NATIVE_CONFIG='{"backend":"native"}'
printf '%s' "$NATIVE_CONFIG" > "$XDG_CONFIG_HOME/omaseal/config.json"
GO_ENV=(env "HOME=$HOME" "GOMODCACHE=${GOMODCACHE:-$REAL_HOME/go/pkg/mod}" "GOCACHE=${GOCACHE:-$REAL_HOME/Library/Caches/go-build}")

echo "== toolchains =="
"$BLOOD" --version
"$GO_BIN" version

echo "== blood checks =="
(cd "$ROOT/blood" && "$BLOOD" check && "$BLOOD" test && "$BLOOD" build)

echo "== go builds =="
"${GO_ENV[@]}" "$GO_BIN" -C "$ROOT/engine" build -o "$TMP/omaseal-go" .
"${GO_ENV[@]}" "$GO_BIN" -C "$ROOT/blood/parity" build -o "$TMP/age-parity" .
BLOOD_CLI="$ROOT/blood/cli"
GO_CLI="$TMP/omaseal-go"
AGE_CLI="$TMP/age-parity"

echo "== age cross-language positive checks =="
AGE_TMP="$TMP/age"; mkdir -p "$AGE_TMP"
"$AGE_CLI" keygen > "$AGE_TMP/go.keys"
GO_ID="$(sed -n 1p "$AGE_TMP/go.keys")"
GO_PUB="$(sed -n 2p "$AGE_TMP/go.keys")"
"$BLOOD_CLI" age-keygen "$AGE_TMP/blood.key" "$AGE_TMP/blood.pub"
BLOOD_ID="$(cat "$AGE_TMP/blood.key")"
BLOOD_PUB="$(cat "$AGE_TMP/blood.pub")"
printf '%s\n' "$GO_PUB" > "$AGE_TMP/go.pub"
printf '%s\n' "$GO_ID" > "$AGE_TMP/go.idfile"
PASSES=0
for size in 0 1 63 64 65 65535 65536 65537 131072 200001; do
  python3 -c 'import os,sys; open(sys.argv[2],"wb").write(os.urandom(int(sys.argv[1])))' "$size" "$AGE_TMP/plain.$size"
  "$AGE_CLI" encrypt-x25519 "$BLOOD_PUB" "$AGE_TMP/plain.$size" "$AGE_TMP/go-xl.go.$size.age"
  "$BLOOD_CLI" age-decrypt-x25519 "$AGE_TMP/blood.key" "$AGE_TMP/go-xl.go.$size.age" "$AGE_TMP/out"
  cmp "$AGE_TMP/plain.$size" "$AGE_TMP/out"; PASSES=$((PASSES+1))
  "$AGE_CLI" encrypt-x25519 "$GO_PUB" "$AGE_TMP/plain.$size" "$AGE_TMP/go-xl.blood.$size.age"
  "$BLOOD_CLI" age-decrypt-x25519 "$AGE_TMP/go.idfile" "$AGE_TMP/go-xl.blood.$size.age" "$AGE_TMP/out"
  cmp "$AGE_TMP/plain.$size" "$AGE_TMP/out"; PASSES=$((PASSES+1))
  "$BLOOD_CLI" age-encrypt-x25519 "$AGE_TMP/blood.pub" "$AGE_TMP/plain.$size" "$AGE_TMP/blood-xl.$size.age"
  "$AGE_CLI" decrypt-x25519 "$BLOOD_ID" "$AGE_TMP/blood-xl.$size.age" "$AGE_TMP/out"
  cmp "$AGE_TMP/plain.$size" "$AGE_TMP/out"; PASSES=$((PASSES+1))
  "$BLOOD_CLI" age-encrypt-x25519 "$AGE_TMP/go.pub" "$AGE_TMP/plain.$size" "$AGE_TMP/blood-xl.go.$size.age"
  "$AGE_CLI" decrypt-x25519 "$GO_ID" "$AGE_TMP/blood-xl.go.$size.age" "$AGE_TMP/out"
  cmp "$AGE_TMP/plain.$size" "$AGE_TMP/out"; PASSES=$((PASSES+1))
done
for size in 0 1 64 65536 131072; do
  python3 -c 'import os,sys; open(sys.argv[2],"wb").write(os.urandom(int(sys.argv[1])))' "$size" "$AGE_TMP/plain.$size"
  "$AGE_CLI" encrypt-scrypt "$PASS" 10 "$AGE_TMP/plain.$size" "$AGE_TMP/go-sc.$size.age"
  "$BLOOD_CLI" age-decrypt-scrypt "$AGE_TMP/go-sc.$size.age" "$AGE_TMP/out"
  cmp "$AGE_TMP/plain.$size" "$AGE_TMP/out"; PASSES=$((PASSES+1))
  "$BLOOD_CLI" age-encrypt-scrypt 10 "$AGE_TMP/plain.$size" "$AGE_TMP/blood-sc.$size.age"
  "$AGE_CLI" decrypt-scrypt "$PASS" "$AGE_TMP/blood-sc.$size.age" "$AGE_TMP/out"
  cmp "$AGE_TMP/plain.$size" "$AGE_TMP/out"; PASSES=$((PASSES+1))
done
printf 'high-work-factor-check' > "$AGE_TMP/plain.hi"
"$BLOOD_CLI" age-encrypt-scrypt 18 "$AGE_TMP/plain.hi" "$AGE_TMP/blood-sc-hi.age"
"$AGE_CLI" decrypt-scrypt "$PASS" "$AGE_TMP/blood-sc-hi.age" "$AGE_TMP/out"
cmp "$AGE_TMP/plain.hi" "$AGE_TMP/out"; PASSES=$((PASSES+1))
echo "age positive checks: $PASSES"

echo "== age negative checks =="
FAILS=0
expect_fail() {
  local label="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "FAIL expected rejection: $label"; FAILS=$((FAILS+1)); else echo "ok reject: $label"; fi
}
# Both files authenticate chunk by chunk and differ only in the final chunk's
# length. The first one is the control that the construction is sound.
"$AGE_CLI" split-final "$BLOOD_PUB" "$AGE_TMP/plain.65536" x "$AGE_TMP/split.age"
"$AGE_CLI" split-final "$BLOOD_PUB" "$AGE_TMP/plain.65536" '' "$AGE_TMP/emptyfinal.age"
{ cat "$AGE_TMP/plain.65536"; printf x; } > "$AGE_TMP/split.want"
"$AGE_CLI" decrypt-x25519 "$BLOOD_ID" "$AGE_TMP/split.age" "$AGE_TMP/out"
cmp "$AGE_TMP/split.want" "$AGE_TMP/out"
"$BLOOD_CLI" age-decrypt-x25519 "$AGE_TMP/blood.key" "$AGE_TMP/split.age" "$AGE_TMP/out"
cmp "$AGE_TMP/split.want" "$AGE_TMP/out"
expect_fail "empty final chunk after data (go)" "$AGE_CLI" decrypt-x25519 "$BLOOD_ID" "$AGE_TMP/emptyfinal.age" "$AGE_TMP/out"
expect_fail "empty final chunk after data (blood)" "$BLOOD_CLI" age-decrypt-x25519 "$AGE_TMP/blood.key" "$AGE_TMP/emptyfinal.age" "$AGE_TMP/out"
"$AGE_CLI" keygen > "$AGE_TMP/other.keys"
OTHER_ID="$(sed -n 1p "$AGE_TMP/other.keys")"
printf '%s\n' "$OTHER_ID" > "$AGE_TMP/other.idfile"
printf 'tamper payload fixture' > "$AGE_TMP/tamper.plain"
"$AGE_CLI" encrypt-x25519 "$GO_PUB" "$AGE_TMP/tamper.plain" "$AGE_TMP/go.base.age"
"$BLOOD_CLI" age-encrypt-x25519 "$AGE_TMP/blood.pub" "$AGE_TMP/tamper.plain" "$AGE_TMP/blood.base.age"
"$AGE_CLI" encrypt-scrypt "$PASS" 10 "$AGE_TMP/tamper.plain" "$AGE_TMP/go.base.scrypt.age"
"$BLOOD_CLI" age-encrypt-scrypt 10 "$AGE_TMP/tamper.plain" "$AGE_TMP/blood.base.scrypt.age"
expect_fail "go x25519 wrong identity" "$AGE_CLI" decrypt-x25519 "$OTHER_ID" "$AGE_TMP/blood.base.age" "$AGE_TMP/out"
expect_fail "blood x25519 wrong identity" "$BLOOD_CLI" age-decrypt-x25519 "$AGE_TMP/other.idfile" "$AGE_TMP/go.base.age" "$AGE_TMP/out"
expect_fail "go scrypt wrong passphrase" "$AGE_CLI" decrypt-scrypt wrong "$AGE_TMP/blood.base.scrypt.age" "$AGE_TMP/out"
expect_fail "blood scrypt wrong passphrase" env OMASEAL_PASSPHRASE=wrong "$BLOOD_CLI" age-decrypt-scrypt "$AGE_TMP/go.base.scrypt.age" "$AGE_TMP/out"
python3 - "$AGE_TMP" <<'PY'
import sys
p=sys.argv[1]
for name in ('go.base.age','blood.base.age','go.base.scrypt.age','blood.base.scrypt.age'):
    data=bytearray(open(f'{p}/{name}','rb').read())
    bad=bytearray(data); bad[-1]^=1; open(f'{p}/{name}.payload','wb').write(bad)
    bad=bytearray(data); marker=b'\n--- '; i=bad.find(marker)
    if i < 0: raise SystemExit('no age header MAC')
    bad[i+len(marker)+5]^=1; open(f'{p}/{name}.mac','wb').write(bad)
PY
# Positive controls: the tamper checks below must fail only because of tamper.
"$AGE_CLI" decrypt-x25519 "$BLOOD_ID" "$AGE_TMP/blood.base.age" "$AGE_TMP/out"
"$BLOOD_CLI" age-decrypt-x25519 "$AGE_TMP/go.idfile" "$AGE_TMP/go.base.age" "$AGE_TMP/out"
"$AGE_CLI" decrypt-scrypt "$PASS" "$AGE_TMP/blood.base.scrypt.age" "$AGE_TMP/out"
"$BLOOD_CLI" age-decrypt-scrypt "$AGE_TMP/go.base.scrypt.age" "$AGE_TMP/out"
for t in payload mac; do
  expect_fail "go decrypt blood x25519 tampered $t" "$AGE_CLI" decrypt-x25519 "$BLOOD_ID" "$AGE_TMP/blood.base.age.$t" "$AGE_TMP/out"
  expect_fail "blood decrypt go x25519 tampered $t" "$BLOOD_CLI" age-decrypt-x25519 "$AGE_TMP/go.idfile" "$AGE_TMP/go.base.age.$t" "$AGE_TMP/out"
  expect_fail "go decrypt blood scrypt tampered $t" "$AGE_CLI" decrypt-scrypt "$PASS" "$AGE_TMP/blood.base.scrypt.age.$t" "$AGE_TMP/out"
  expect_fail "blood decrypt go scrypt tampered $t" "$BLOOD_CLI" age-decrypt-scrypt "$AGE_TMP/go.base.scrypt.age.$t" "$AGE_TMP/out"
done

echo "== native store interop =="
"$BLOOD_CLI" init
printf 'blood-v1' | "$BLOOD_CLI" set cross account1
printf 'blood-v2' | "$BLOOD_CLI" set omaseal://cross/account1
[ "$("$BLOOD_CLI" get cross account1)" = "blood-v2" ]
[ "$("$BLOOD_CLI" get --version 1 cross account1)" = "blood-v1" ]
printf '%s' "$PASS" | "$GO_CLI" agent unlock --passphrase-stdin > "$TMP/unlock.log" 2>&1
[ "$("$GO_CLI" get cross account1)" = "blood-v2" ] || { cat "$TMP/unlock.log"; exit 1; }
printf 'go-v1-account2' | "$GO_CLI" set cross account2 >/dev/null
[ "$("$BLOOD_CLI" get cross account2)" = "go-v1-account2" ]
printf 'go-v3' | "$GO_CLI" set cross account1 >/dev/null
HIST="$("$BLOOD_CLI" history cross account1)"
printf '%s\n' "$HIST"
printf '%s\n' "$HIST" | grep -q 'v3'
printf '%s\n' "$HIST" | grep -q 'v2'
printf '%s\n' "$HIST" | grep -q 'v1'
[ "$("$BLOOD_CLI" get --version 2 cross account1)" = "blood-v2" ]
"$BLOOD_CLI" list --json > "$TMP/blood-list.json"
python3 - "$TMP/blood-list.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); assert len(d)==2 and all(x.get('service') for x in d)
PY
"$GO_CLI" list --json > "$TMP/go-list.json" 2>/dev/null
python3 - "$TMP/go-list.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); assert len(d)==2 and all(x.get('service') for x in d)
PY
echo "ok cross-language set/get/history/list"

echo "== recipients interop =="
"$AGE_CLI" keygen > "$TMP/recipient.keys"
RECIPIENT_PUB="$(sed -n 2p "$TMP/recipient.keys")"
# omaseal-blood cannot change recipients; the file is written as Go lays it out.
expect_fail "blood recipients add unsupported" "$BLOOD_CLI" recipients add "$RECIPIENT_PUB" --name replica
printf '{"recipients":[{"name":"replica","pubkey":"%s"}]}' "$RECIPIENT_PUB" > "$XDG_STATE_HOME/omaseal/native/recipients.json"
"$BLOOD_CLI" recipients list --json > "$TMP/blood-recipients.json"
"$GO_CLI" recipients list --json > "$TMP/go-recipients.json" 2>/dev/null
python3 - "$TMP/blood-recipients.json" "$TMP/go-recipients.json" <<'PY'
import json,sys
for path in sys.argv[1:]:
    d=json.load(open(path)); assert d['local'].startswith('age1') and d['recipients'][0]['name']=='replica'
PY
echo "ok recipients list cross-read"

echo "== replica refusal =="
mkdir -p "$XDG_CONFIG_HOME/omaseal"
printf '{"backend":"native","replica":true}' > "$XDG_CONFIG_HOME/omaseal/config.json"
expect_fail "blood replica set refused" bash -c 'printf "nope" | "$1" set cross account1 >/dev/null 2>&1' _ "$BLOOD_CLI"
expect_fail "blood replica delete refused" "$BLOOD_CLI" del cross account1
expect_fail "blood replica purge refused" "$BLOOD_CLI" purge cross account1
[ "$("$BLOOD_CLI" get cross account1)" = "go-v3" ]
printf '%s' "$NATIVE_CONFIG" > "$XDG_CONFIG_HOME/omaseal/config.json"
expect_fail "blood recipients rm unsupported" "$BLOOD_CLI" recipients rm replica
rm "$XDG_STATE_HOME/omaseal/native/recipients.json"
echo "ok replica mutations refused, reads allowed"

echo "== legacy format 1 upgrade and unknown format refusal =="
STORE_JSON="$XDG_STATE_HOME/omaseal/native/store.json"
python3 - "$STORE_JSON" "$TMP/store-v2.json" <<'PY'
import json,sys
s=json.load(open(sys.argv[1]))
open(sys.argv[2],'w').write(json.dumps(s,separators=(',',':')))
legacy={'format':1,'items':{it['key']:{'ct':it['ct'],'created':it['created'],'updated':it['updated']} for it in s['items']}}
# A migrated record: provenance has to survive the upgrade.
legacy['items']['cross/account2']['external']=True
open(sys.argv[1],'w').write(json.dumps(legacy,separators=(',',':')))
PY
[ "$("$BLOOD_CLI" get cross account2)" = "go-v1-account2" ]
printf 'legacy-upgraded' | "$BLOOD_CLI" set cross account3
python3 - "$STORE_JSON" <<'PY'
import json,sys
s=json.load(open(sys.argv[1])); assert s['format']==2 and isinstance(s['items'],list)
ext={it['key']:it.get('external',False) for it in s['items']}
assert ext['cross/account2'] is True, 'external:true lost in the format 1 upgrade'
assert ext['cross/account1'] is False and ext['cross/account3'] is False
PY
[ "$("$BLOOD_CLI" get cross account3)" = "legacy-upgraded" ]
python3 - "$STORE_JSON" <<'PY'
import json,sys
s=json.load(open(sys.argv[1])); s['format']=3; open(sys.argv[1],'w').write(json.dumps(s))
PY
expect_fail "unknown store format refused" "$BLOOD_CLI" get cross account2
printf '{"format":2,"items":{}}' > "$STORE_JSON"
expect_fail "non-array store items refused" bash -c 'printf x | "$1" set cross account1' _ "$BLOOD_CLI"
[ "$(cat "$STORE_JSON")" = '{"format":2,"items":{}}' ]
cp "$TMP/store-v2.json" "$STORE_JSON"
printf 'slash-value' | "$BLOOD_CLI" set cross team/token >/dev/null
python3 - "$STORE_JSON" <<'PY'
import json,sys
s=json.load(open(sys.argv[1]))
legacy={'format':1,'items':{it['key']:{'ct':it['ct'],'created':it['created'],'updated':it['updated']} for it in s['items']}}
open(sys.argv[1],'w').write(json.dumps(legacy))
PY
[ "$("$BLOOD_CLI" get cross team/token)" = "slash-value" ]
"$BLOOD_CLI" list --json >/dev/null
cp "$TMP/store-v2.json" "$STORE_JSON"
PUB_FILE="$XDG_STATE_HOME/omaseal/native/identity.pub"
cp "$PUB_FILE" "$TMP/identity.pub.orig"
rm "$PUB_FILE"
"$BLOOD_CLI" init >/dev/null
cmp "$PUB_FILE" "$TMP/identity.pub.orig"
expect_fail "blood double init refused" "$BLOOD_CLI" init
echo "ok legacy read/upgrade, slash account, bad containers, partial init recovery"

echo "== blood agent session =="
if [ "$(uname -s)" != Linux ]; then
  echo "SKIP: agent sessions need Linux tmpfs"
else
BLOOD_RUN="/dev/shm/omaseal-blood-$(id -u)"
cp -R "$XDG_RUNTIME_DIR/omaseal" "$TMP/go-runtime-before"
env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent lock >/dev/null
[ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent status --json)" = '{"session_active":false}' ]
expect_fail "blood get without passphrase or session" env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1
expect_fail "blood unlock without passphrase" env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent unlock
printf '%s\n' "$PASS" | env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent unlock --passphrase-stdin | grep -q '^unlocked until '
env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent status | grep -q '^session active;'
env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent status --json > "$TMP/session-status.json"
python3 - "$TMP/session-status.json" "$BLOOD_RUN" <<'PY'
import json,os,stat,sys
d=json.load(open(sys.argv[1])); run=sys.argv[2]
assert d['session_active'] is True
assert isinstance(d['expires'], int) and 0 < d['remaining_seconds'] <= 900
assert d['expires_at'].endswith('Z')
assert stat.S_IMODE(os.stat(run).st_mode) == 0o700
assert not os.path.exists(os.path.join(run,'native-session.age'))
for name in ('native-session.json','session-start'):
    p=os.path.join(run,name)
    assert os.path.isfile(p), p
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600, p
PY
[ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1)" = "go-v3" ]
[ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get --version 2 cross account1)" = "blood-v2" ]
SESSION_BEFORE="$(cat "$BLOOD_RUN/native-session.json")"
if printf 'wrong-passphrase\n' | env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent unlock --passphrase-stdin >/dev/null 2>&1; then
  echo "FAIL expected rejection: blood unlock wrong passphrase"; FAILS=$((FAILS+1))
else
  echo "ok reject: blood unlock wrong passphrase"
fi
[ "$(cat "$BLOOD_RUN/native-session.json")" = "$SESSION_BEFORE" ]
[ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent status --json)" != '{"session_active":false}' ]
[ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1)" = "go-v3" ]
env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent lock >/dev/null
[ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent status --json)" = '{"session_active":false}' ]
for name in native-session.json native-session.age session-start; do
  [ ! -e "$BLOOD_RUN/$name" ] || { echo "FAIL session file survived lock: $name"; exit 1; }
done
expect_fail "blood get after lock" env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1
[ "$(OMASEAL_PASSPHRASE="$PASS" "$BLOOD_CLI" get cross account2)" = "go-v1-account2" ]
expect_fail "blood get with env does not mint session" env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account2
[ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent status --json)" = '{"session_active":false}' ]
printf '%s\n' "$PASS" | env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent unlock --passphrase-stdin >/dev/null
python3 - "$BLOOD_RUN/native-session.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d['expires']=1; open(p,'w').write(json.dumps(d,separators=(',',':')))
PY
expect_fail "blood expired session ignored" env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1
for name in native-session.json native-session.age session-start; do
  [ ! -e "$BLOOD_RUN/$name" ] || { echo "FAIL expired session file survived: $name"; exit 1; }
done
[ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent status --json)" = '{"session_active":false}' ]
printf '%s\n' "$PASS" | env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent unlock --passphrase-stdin >/dev/null
python3 - "$BLOOD_RUN/native-session.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d['ct']='AAAA'; open(p,'w').write(json.dumps(d,separators=(',',':')))
PY
expect_fail "blood corrupt session ignored without passphrase" env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1
[ "$(OMASEAL_PASSPHRASE="$PASS" "$BLOOD_CLI" get cross account1)" = "go-v3" ]
expect_fail "blood corrupt session not replaced by env get" env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1
printf '%s\n' "$PASS" | env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent unlock --passphrase-stdin >/dev/null
[ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1)" = "go-v3" ]
env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent lock >/dev/null
for i in 1 2 3 4 5; do
  (printf '%s\n' "$PASS" | env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent unlock --passphrase-stdin >/dev/null) &
  first=$!
  (printf '%s\n' "$PASS" | env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent unlock --passphrase-stdin >/dev/null) &
  second=$!
  wait "$first"
  wait "$second"
  [ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1)" = "go-v3" ] || { echo "FAIL concurrent unlock left invalid session"; exit 1; }
  env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent lock >/dev/null
done
# The session location does not follow the environment.
mkdir -p "$TMP/tmp-runtime"
printf '%s\n' "$PASS" | env -u OMASEAL_PASSPHRASE -u XDG_RUNTIME_DIR TMPDIR="$TMP/tmp-runtime" "$BLOOD_CLI" agent unlock --passphrase-stdin >/dev/null
[ "$(env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1)" = "go-v3" ]
env -u OMASEAL_PASSPHRASE -u XDG_RUNTIME_DIR TMPDIR="$TMP/tmp-runtime" "$BLOOD_CLI" agent lock >/dev/null
expect_fail "blood lock reaches the session from another environment" env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" get cross account1
printf '%s\n' "$PASS" | env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent unlock --passphrase-stdin >/dev/null
chmod 500 "$BLOOD_RUN"
if env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent lock >/dev/null 2>&1; then
  chmod 700 "$BLOOD_RUN"
  echo "FAIL: blood lock removal failure was not reported"; exit 1
else
  chmod 700 "$BLOOD_RUN"
  echo "ok reject: blood lock removal failure reported"
fi
[ -f "$BLOOD_RUN/native-session.json" ]
env -u OMASEAL_PASSPHRASE "$BLOOD_CLI" agent lock >/dev/null
diff -r "$TMP/go-runtime-before" "$XDG_RUNTIME_DIR/omaseal"
echo "ok agent unlock/status/lock, expiry, wrong passphrase, corrupt session, concurrent unlock, fixed location, lock failure, Go runtime isolation"
fi

echo "== result =="
if [ "$FAILS" -ne 0 ]; then echo "negative failures: $FAILS"; exit 1; fi
echo "parity checks passed; failures: $FAILS"
