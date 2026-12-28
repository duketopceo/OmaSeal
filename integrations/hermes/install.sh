#!/usr/bin/env bash
# Link this plugin into Hermes' user plugin directory. Safe to re-run.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
PLUGINS_DIR="$HERMES_HOME/plugins"
LINK="$PLUGINS_DIR/omaseal"

mkdir -p "$PLUGINS_DIR"

if [ -e "$LINK" ] && [ ! -L "$LINK" ]; then
  echo "refusing: $LINK exists and is not a symlink; move it first" >&2
  exit 1
fi

ln -sfn "$SRC_DIR" "$LINK"
echo "linked $LINK -> $SRC_DIR"
echo
echo "Enable it in $HERMES_HOME/config.yaml:"
cat <<'EOF'

plugins:
  enabled:
    - omaseal

secrets:
  omaseal:
    enabled: true
    env:
      OPENROUTER_API_KEY: "openrouter/default"
EOF
