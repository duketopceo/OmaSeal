#!/usr/bin/env bash
# Builds Go and Blood implementations, then benchmarks CLI-level operations on
# ephemeral fixtures. Requires hyperfine and python3. Results are measured on
# the local machine; they are not a security audit or general performance claim.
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
if ! command -v hyperfine >/dev/null 2>&1; then echo "FAIL: hyperfine not found"; exit 1; fi
if ! command -v python3 >/dev/null 2>&1; then echo "FAIL: python3 not found"; exit 1; fi

RUNS="${RUNS:-8}"
WARMUP="${WARMUP:-2}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/omaseal-bench.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT
# `agent lock` also clears old locations under TMPDIR: keep it in the sandbox.
export TMPDIR="$TMP/tmp"; mkdir -p "$TMPDIR"

REAL_HOME="${HOME}"
export GOMODCACHE="${GOMODCACHE:-$REAL_HOME/go/pkg/mod}"
export GOCACHE="${GOCACHE:-$REAL_HOME/Library/Caches/go-build}"

echo "== environment =="
uname -sm
sw_vers -productVersion 2>/dev/null || true
sysctl -n machdep.cpu.brand_string 2>/dev/null || true
"$BLOOD" --version
"$GO_BIN" version
echo "runs=$RUNS warmup=$WARMUP"

echo "== builds =="
(cd "$ROOT/blood" && "$BLOOD" check && "$BLOOD" test && "$BLOOD" build)
"$GO_BIN" -C "$ROOT/engine" build -o "$TMP/omaseal-go" .
"$GO_BIN" -C "$ROOT/blood/parity" build -o "$TMP/age-parity" .
BLOOD_CLI="$ROOT/blood/cli"
GO_CLI="$TMP/omaseal-go"
AGE_CLI="$TMP/age-parity"
echo "blood-cli-bytes=$(wc -c < "$BLOOD_CLI" | tr -d ' ')"
echo "go-cli-bytes=$(wc -c < "$GO_CLI" | tr -d ' ')"
echo "go-age-parity-bytes=$(wc -c < "$AGE_CLI" | tr -d ' ')"

# Isolate all runtime state before invoking either CLI.
PASS='ephemeral-benchmark-passphrase'
export HOME="$TMP/home"
export XDG_STATE_HOME="$TMP/state"
export XDG_CONFIG_HOME="$TMP/config"
export XDG_RUNTIME_DIR="$TMP/run"
export OMASEAL_PASSPHRASE="$PASS"
mkdir -p "$HOME" "$XDG_STATE_HOME" "$XDG_CONFIG_HOME" "$XDG_RUNTIME_DIR" "$TMP/results" "$TMP/age" "$TMP/go-rounds" "$TMP/blood-rounds"

# Separate stores per implementation. Go unlocks once before timing. Blood
# unlocks once for warm session cases; a separate cold case locks per run.
# Env-passphrase gets do not mint a session; only explicit unlock does.
GO_STATE="$TMP/state-go"; GO_CONFIG="$TMP/config-go"; GO_RUNTIME="$TMP/run-go"
BLOOD_STATE="$TMP/state-blood"; BLOOD_CONFIG="$TMP/config-blood"; BLOOD_RUNTIME="$TMP/run-blood"
mkdir -p "$GO_STATE" "$GO_CONFIG" "$GO_RUNTIME" "$BLOOD_STATE" "$BLOOD_CONFIG" "$BLOOD_RUNTIME"

GOENV=(env "XDG_STATE_HOME=$GO_STATE" "XDG_CONFIG_HOME=$GO_CONFIG" "XDG_RUNTIME_DIR=$GO_RUNTIME" "HOME=$HOME" "OMASEAL_PASSPHRASE=$PASS")
BLOODENV=(env "XDG_STATE_HOME=$BLOOD_STATE" "XDG_CONFIG_HOME=$BLOOD_CONFIG" "XDG_RUNTIME_DIR=$BLOOD_RUNTIME" "HOME=$HOME" "OMASEAL_PASSPHRASE=$PASS")

# Go has no noninteractive init command, so seed its native identity with the
# reference age tool in the same file layout. Blood initializes its own store.
mkdir -p "$GO_STATE/omaseal/native" "$GO_CONFIG/omaseal"
printf '{"backend":"native"}' > "$GO_CONFIG/omaseal/config.json"
chmod 700 "$GO_STATE/omaseal/native"
"$AGE_CLI" keygen > "$TMP/go-native.keys"
sed -n 1p "$TMP/go-native.keys" | tr -d '\n' > "$TMP/go-native.id"
"$AGE_CLI" encrypt-scrypt "$PASS" 18 "$TMP/go-native.id" "$GO_STATE/omaseal/native/identity.age"
sed -n 2p "$TMP/go-native.keys" > "$GO_STATE/omaseal/native/identity.pub"
chmod 600 "$GO_STATE/omaseal/native/identity.age" "$GO_STATE/omaseal/native/identity.pub"
"${BLOODENV[@]}" "$BLOOD_CLI" init >/dev/null
printf '%s' "$PASS" | "${GOENV[@]}" "$GO_CLI" agent unlock --passphrase-stdin >/dev/null 2>&1
printf 'warmup-secret' | "${GOENV[@]}" "$GO_CLI" set bench acct >/dev/null 2>&1
printf 'warmup-secret' | "${BLOODENV[@]}" "$BLOOD_CLI" set bench acct >/dev/null
printf '%s' "$PASS" | "${BLOODENV[@]}" "$BLOOD_CLI" agent unlock --passphrase-stdin >/dev/null
[ "$(env -u OMASEAL_PASSPHRASE XDG_STATE_HOME="$BLOOD_STATE" XDG_CONFIG_HOME="$BLOOD_CONFIG" XDG_RUNTIME_DIR="$BLOOD_RUNTIME" HOME="$HOME" "$BLOOD_CLI" get bench acct)" = "warmup-secret" ]

# age fixtures
AGE_TMP="$TMP/age"
"$AGE_CLI" keygen > "$AGE_TMP/go.keys"
GO_ID="$(sed -n 1p "$AGE_TMP/go.keys")"
GO_PUB="$(sed -n 2p "$AGE_TMP/go.keys")"
"$BLOOD_CLI" age-keygen "$AGE_TMP/blood.key" "$AGE_TMP/blood.pub"
BLOOD_ID="$(cat "$AGE_TMP/blood.key")"
python3 -c 'import os,sys; open(sys.argv[1],"wb").write(os.urandom(1048576))' "$AGE_TMP/plain-1m"
python3 -c 'import os,sys; open(sys.argv[1],"wb").write(os.urandom(65536))' "$AGE_TMP/plain-64k"
: > "$AGE_TMP/plain-empty"
"$AGE_CLI" encrypt-x25519 "$GO_PUB" "$AGE_TMP/plain-1m" "$AGE_TMP/go-decrypt-source.age"
"$BLOOD_CLI" age-encrypt-x25519 "$AGE_TMP/blood.pub" "$AGE_TMP/plain-1m" "$AGE_TMP/blood-decrypt-source.age"
"$AGE_CLI" encrypt-x25519 "$GO_PUB" "$AGE_TMP/plain-64k" "$AGE_TMP/go-decrypt-scrypt10.age"
"$AGE_CLI" encrypt-scrypt "$PASS" 10 "$AGE_TMP/plain-64k" "$AGE_TMP/go-decrypt-scrypt10.age"
"$BLOOD_CLI" age-encrypt-scrypt 10 "$AGE_TMP/plain-64k" "$AGE_TMP/blood-decrypt-scrypt10.age"
"$AGE_CLI" encrypt-scrypt "$PASS" 15 "$AGE_TMP/plain-empty" "$AGE_TMP/go-decrypt-scrypt15.age"
"$BLOOD_CLI" age-encrypt-scrypt 15 "$AGE_TMP/plain-empty" "$AGE_TMP/blood-decrypt-scrypt15.age"

N=0
bench() {
  local label="$1" command="$2"
  N=$((N+1))
  printf 'case %02d: %s\n' "$N" "$label"
  # hyperfine runs the command in bash so pipes and redirections are measured.
  hyperfine --warmup "$WARMUP" --runs "$RUNS" --shell bash --style none \
    --export-json "$TMP/results/$(printf '%02d' "$N")_${label}.json" "$command" >/dev/null
}

bench 'age-x25519-encrypt-1MiB-go' \
  "\"$AGE_CLI\" encrypt-x25519 \"$GO_PUB\" \"$AGE_TMP/plain-1m\" \"$AGE_TMP/go-enc.out.age\""
bench 'age-x25519-encrypt-1MiB-blood' \
  "\"$BLOOD_CLI\" age-encrypt-x25519 \"$AGE_TMP/blood.pub\" \"$AGE_TMP/plain-1m\" \"$AGE_TMP/blood-enc.out.age\""
bench 'age-x25519-decrypt-1MiB-go' \
  "\"$AGE_CLI\" decrypt-x25519 \"$GO_ID\" \"$AGE_TMP/go-decrypt-source.age\" \"$AGE_TMP/go-dec.out\""
bench 'age-x25519-decrypt-1MiB-blood' \
  "\"$BLOOD_CLI\" age-decrypt-x25519 \"$AGE_TMP/blood.key\" \"$AGE_TMP/blood-decrypt-source.age\" \"$AGE_TMP/blood-dec.out\""

bench 'age-scrypt10-encrypt-64KiB-go' \
  "\"$AGE_CLI\" encrypt-scrypt \"$PASS\" 10 \"$AGE_TMP/plain-64k\" \"$AGE_TMP/go-enc.scrypt10.age\""
bench 'age-scrypt10-encrypt-64KiB-blood' \
  "\"$BLOOD_CLI\" age-encrypt-scrypt 10 \"$AGE_TMP/plain-64k\" \"$AGE_TMP/blood-enc.scrypt10.age\""
bench 'age-scrypt10-decrypt-64KiB-go' \
  "\"$AGE_CLI\" decrypt-scrypt \"$PASS\" \"$AGE_TMP/go-decrypt-scrypt10.age\" \"$AGE_TMP/go-dec.scrypt10.out\""
bench 'age-scrypt10-decrypt-64KiB-blood' \
  "\"$BLOOD_CLI\" age-decrypt-scrypt \"$AGE_TMP/blood-decrypt-scrypt10.age\" \"$AGE_TMP/blood-dec.scrypt10.out\""

bench 'age-scrypt15-encrypt-0B-go' \
  "\"$AGE_CLI\" encrypt-scrypt \"$PASS\" 15 \"$AGE_TMP/plain-empty\" \"$AGE_TMP/go-enc.scrypt15.age\""
bench 'age-scrypt15-encrypt-0B-blood' \
  "\"$BLOOD_CLI\" age-encrypt-scrypt 15 \"$AGE_TMP/plain-empty\" \"$AGE_TMP/blood-enc.scrypt15.age\""
bench 'age-scrypt15-decrypt-0B-go' \
  "\"$AGE_CLI\" decrypt-scrypt \"$PASS\" \"$AGE_TMP/go-decrypt-scrypt15.age\" \"$AGE_TMP/go-dec.scrypt15.out\""
bench 'age-scrypt15-decrypt-0B-blood' \
  "\"$BLOOD_CLI\" age-decrypt-scrypt \"$AGE_TMP/blood-decrypt-scrypt15.age\" \"$AGE_TMP/blood-dec.scrypt15.out\""

GO_PREFIX="XDG_STATE_HOME=\"$GO_STATE\" XDG_CONFIG_HOME=\"$GO_CONFIG\" XDG_RUNTIME_DIR=\"$GO_RUNTIME\" HOME=\"$HOME\" OMASEAL_PASSPHRASE=\"$PASS\""
BLOOD_PREFIX="XDG_STATE_HOME=\"$BLOOD_STATE\" XDG_CONFIG_HOME=\"$BLOOD_CONFIG\" XDG_RUNTIME_DIR=\"$BLOOD_RUNTIME\" HOME=\"$HOME\" OMASEAL_PASSPHRASE=\"$PASS\""
BLOOD_WARM_PREFIX="env -u OMASEAL_PASSPHRASE XDG_STATE_HOME=\"$BLOOD_STATE\" XDG_CONFIG_HOME=\"$BLOOD_CONFIG\" XDG_RUNTIME_DIR=\"$BLOOD_RUNTIME\" HOME=\"$HOME\""
bench 'store-set-go' \
  "printf 'bench-secret' | $GO_PREFIX \"$GO_CLI\" set bench acct >/dev/null 2>&1"
bench 'store-set-blood' \
  "printf 'bench-secret' | $BLOOD_PREFIX \"$BLOOD_CLI\" set bench acct >/dev/null"
bench 'store-get-go' \
  "$GO_PREFIX \"$GO_CLI\" get bench acct >/dev/null 2>&1"
bench 'store-get-blood' \
  "$BLOOD_WARM_PREFIX \"$BLOOD_CLI\" get bench acct >/dev/null"
bench 'store-cold-unlock-get-go' \
  "$GO_PREFIX \"$GO_CLI\" agent lock >/dev/null 2>&1 && printf '%s' \"$PASS\" | $GO_PREFIX \"$GO_CLI\" agent unlock --passphrase-stdin >/dev/null 2>&1 && $GO_PREFIX \"$GO_CLI\" get bench acct >/dev/null 2>&1"
bench 'store-cold-unlock-get-blood' \
  "$BLOOD_WARM_PREFIX \"$BLOOD_CLI\" agent lock >/dev/null && printf '%s' \"$PASS\" | $BLOOD_PREFIX \"$BLOOD_CLI\" agent unlock --passphrase-stdin >/dev/null && $BLOOD_WARM_PREFIX \"$BLOOD_CLI\" get bench acct >/dev/null"
bench 'store-get-blood-cold-env' \
  "$BLOOD_WARM_PREFIX \"$BLOOD_CLI\" agent lock >/dev/null && $BLOOD_PREFIX \"$BLOOD_CLI\" get bench acct >/dev/null"
bench 'agent-unlock-go' \
  "printf '%s' \"$PASS\" | $GO_PREFIX \"$GO_CLI\" agent unlock --passphrase-stdin >/dev/null 2>&1"
bench 'agent-unlock-blood' \
  "printf '%s' \"$PASS\" | $BLOOD_PREFIX \"$BLOOD_CLI\" agent unlock --passphrase-stdin >/dev/null"
bench 'agent-status-go' \
  "$GO_PREFIX \"$GO_CLI\" agent status --json >/dev/null 2>&1"
bench 'agent-status-blood' \
  "$BLOOD_WARM_PREFIX \"$BLOOD_CLI\" agent status --json >/dev/null"
bench 'store-list-json-go' \
  "$GO_PREFIX \"$GO_CLI\" list --json >/dev/null 2>&1"
bench 'store-list-json-blood' \
  "$BLOOD_PREFIX \"$BLOOD_CLI\" list --json >/dev/null"
bench 'store-history-go' \
  "$GO_PREFIX \"$GO_CLI\" history bench acct >/dev/null 2>&1"
bench 'store-history-blood' \
  "$BLOOD_PREFIX \"$BLOOD_CLI\" history bench acct >/dev/null"

echo "== summary =="
python3 - "$TMP/results" <<'PY'
import json, os, statistics, sys
root=sys.argv[1]
rows=[]
for name in sorted(os.listdir(root)):
    if not name.endswith('.json'): continue
    label=name.split('_',1)[1][:-5]
    data=json.load(open(os.path.join(root,name)))
    r=data['results'][0]
    ms=r.get('measurements')
    if ms:
        times=[m['time_wall_clock']['value'] for m in ms]
        peak=max(m.get('memory_peak_resident',{}).get('value',0.0) for m in ms)/1048576.0
    else:
        times=r['times']
        peak=0.0
    rows.append((label, len(times), statistics.mean(times)*1000,
                 statistics.median(times)*1000, min(times)*1000, max(times)*1000,
                 statistics.stdev(times)*1000 if len(times)>1 else 0.0, peak))
print('| Case | Runs | Mean ms | Median ms | Min ms | Max ms | Stddev ms | Peak RSS MiB |')
print('|---|---:|---:|---:|---:|---:|---:|---:|')
for row in rows:
    print(f'| {row[0]} | {row[1]} | {row[2]:.2f} | {row[3]:.2f} | {row[4]:.2f} | {row[5]:.2f} | {row[6]:.2f} | {row[7]:.1f} |')
PY
echo "== benchmark complete =="
