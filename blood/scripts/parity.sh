#!/usr/bin/env bash
# Builds both implementations in a temporary directory and executes bounded
# cross-language age and native-store interoperability checks.
# All keys, passphrases, and stores are ephemeral and isolated.
set -euo pipefail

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

REAL_HOME="${HOME}"
PASS='ephemeral-parity-passphrase'
export XDG_STATE_HOME="$TMP/state"
export XDG_CONFIG_HOME="$TMP/config"
export XDG_RUNTIME_DIR="$TMP/run"
export HOME="$TMP/home"
export OMASEAL_PASSPHRASE="$PASS"
mkdir -p "$XDG_STATE_HOME" "$XDG_CONFIG_HOME" "$XDG_RUNTIME_DIR" "$HOME"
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
"$AGE_CLI" keygen > "$AGE_TMP/other.keys"
OTHER_ID="$(sed -n 1p "$AGE_TMP/other.keys")"
printf 'tamper payload fixture' > "$AGE_TMP/tamper.plain"
"$AGE_CLI" encrypt-x25519 "$GO_PUB" "$AGE_TMP/tamper.plain" "$AGE_TMP/go.base.age"
"$BLOOD_CLI" age-encrypt-x25519 "$AGE_TMP/blood.pub" "$AGE_TMP/tamper.plain" "$AGE_TMP/blood.base.age"
"$AGE_CLI" encrypt-scrypt "$PASS" 10 "$AGE_TMP/tamper.plain" "$AGE_TMP/go.base.scrypt.age"
"$BLOOD_CLI" age-encrypt-scrypt 10 "$AGE_TMP/tamper.plain" "$AGE_TMP/blood.base.scrypt.age"
expect_fail "go x25519 wrong identity" "$AGE_CLI" decrypt-x25519 "$OTHER_ID" "$AGE_TMP/blood.base.age" "$AGE_TMP/out"
expect_fail "blood x25519 wrong identity" "$BLOOD_CLI" age-decrypt-x25519 "$AGE_TMP/other.keys" "$AGE_TMP/go.base.age" "$AGE_TMP/out"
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
for t in payload mac; do
  expect_fail "go decrypt blood x25519 tampered $t" "$AGE_CLI" decrypt-x25519 "$GO_ID" "$AGE_TMP/blood.base.age.$t" "$AGE_TMP/out"
  expect_fail "blood decrypt go x25519 tampered $t" "$BLOOD_CLI" age-decrypt-x25519 "$AGE_TMP/blood.key" "$AGE_TMP/go.base.age.$t" "$AGE_TMP/out"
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
"$BLOOD_CLI" recipients add "$RECIPIENT_PUB" --name replica
"$BLOOD_CLI" recipients list --json > "$TMP/blood-recipients.json"
"$GO_CLI" recipients list --json > "$TMP/go-recipients.json" 2>/dev/null
python3 - "$TMP/blood-recipients.json" "$TMP/go-recipients.json" <<'PY'
import json,sys
for path in sys.argv[1:]:
    d=json.load(open(path)); assert d['local'].startswith('age1') and d['recipients'][0]['name']=='replica'
PY
echo "ok recipients add/list cross-read"

echo "== replica refusal =="
mkdir -p "$XDG_CONFIG_HOME/omaseal"
printf '{"backend":"native","replica":true}' > "$XDG_CONFIG_HOME/omaseal/config.json"
expect_fail "blood replica set refused" bash -c 'printf "nope" | "$1" set cross account1 >/dev/null 2>&1' _ "$BLOOD_CLI"
expect_fail "blood replica recipients add refused" "$BLOOD_CLI" recipients add "$RECIPIENT_PUB" --name blocked
expect_fail "blood replica recipients rm refused" "$BLOOD_CLI" recipients rm replica
[ "$("$BLOOD_CLI" get cross account1)" = "go-v3" ]
rm "$XDG_CONFIG_HOME/omaseal/config.json"
"$BLOOD_CLI" recipients rm replica
"$BLOOD_CLI" recipients list --json | python3 -c 'import json,sys; assert json.load(sys.stdin)["recipients"]==[]'
echo "ok replica mutations refused, reads allowed, recipients rm works"

echo "== legacy format 1 upgrade and unknown format refusal =="
STORE_JSON="$XDG_STATE_HOME/omaseal/native/store.json"
python3 - "$STORE_JSON" "$TMP/store-v2.json" <<'PY'
import json,sys
s=json.load(open(sys.argv[1]))
open(sys.argv[2],'w').write(json.dumps(s,separators=(',',':')))
legacy={'format':1,'items':{it['key']:{'ct':it['ct'],'created':it['created'],'updated':it['updated']} for it in s['items']}}
open(sys.argv[1],'w').write(json.dumps(legacy,separators=(',',':')))
PY
[ "$("$BLOOD_CLI" get cross account2)" = "go-v1-account2" ]
printf 'legacy-upgraded' | "$BLOOD_CLI" set cross account3
python3 - "$STORE_JSON" <<'PY'
import json,sys
s=json.load(open(sys.argv[1])); assert s['format']==2 and isinstance(s['items'],list)
PY
[ "$("$BLOOD_CLI" get cross account3)" = "legacy-upgraded" ]
python3 - "$STORE_JSON" <<'PY'
import json,sys
s=json.load(open(sys.argv[1])); s['format']=3; open(sys.argv[1],'w').write(json.dumps(s))
PY
expect_fail "unknown store format refused" "$BLOOD_CLI" get cross account2
cp "$TMP/store-v2.json" "$STORE_JSON"
echo "ok legacy read/upgrade and unknown-format refusal"

echo "== result =="
if [ "$FAILS" -ne 0 ]; then echo "negative failures: $FAILS"; exit 1; fi
echo "parity checks passed; failures: $FAILS"
