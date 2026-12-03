#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=false
PREFIX="${HOME}/.local"
BIN_DIR="${PREFIX}/bin"

usage() {
  echo "Usage: $0 [--dry-run] [--prefix <dir>]"
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    --prefix)
      if [[ $# -lt 2 ]]; then
        echo "Error: --prefix requires a directory argument" >&2
        usage
      fi
      PREFIX="$2"
      BIN_DIR="${PREFIX}/bin"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "Unknown option: $1"
      usage
      ;;
  esac
done

# Pinned release — bump on each release. Immutable tag + embedded checksums
# bind this installer to the reviewed snapshot; there is deliberately no
# version override: a version without an installer-embedded digest could only
# be checked against checksums fetched from the same mutable release, which
# is not an independent integrity binding.
OMASEAL_VERSION="v0.7.3"
PLUGIN_DIR="${HOME}/.config/omarchy/plugins/io.github.duketopceo.omaseal"
OMASEAL_SIGNING_FINGERPRINT="${OMASEAL_SIGNING_FINGERPRINT:-}"
OMASEAL_KEYSERVER="${OMASEAL_KEYSERVER:-keyserver.ubuntu.com}"

ARCH=$(uname -m)
case "$ARCH" in
  x86_64)
    ARCH_NAME=x86_64
    EXPECTED_SHA256="a9595212eb91ee1b65bdb1512e0d27aff0ca1c74d329e63f9fe956c5178b892b"
    ;;
  aarch64|arm64)
    ARCH_NAME=aarch64
    EXPECTED_SHA256="bcebe56155993435771c8d1ad0df479d510c8011fce7f55a1c1423b47935e3c3"
    ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

TARBALL="omaseal-linux-${ARCH_NAME}.tar.gz"
RELEASE_BASE="https://github.com/duketopceo/OmaSeal/releases/download/${OMASEAL_VERSION}"
DOWNLOAD_URL="${RELEASE_BASE}/${TARBALL}"
SUMS_URL="${RELEASE_BASE}/sha256sums.txt"
SIG_URL="${RELEASE_BASE}/sha256sums.txt.asc"

echo "Downloading OmaSeal for ${ARCH_NAME}..."
echo "  URL: ${DOWNLOAD_URL}"

if [[ "$DRY_RUN" == true ]]; then
  echo "[dry-run] Would download: ${TARBALL} and sha256sums.txt"
  echo "[dry-run] Would extract ${TARBALL} -> ${BIN_DIR}/omaseal.new"
  echo "[dry-run] Would run ${BIN_DIR}/omaseal.new --version"
  echo "[dry-run] Would rename ${BIN_DIR}/omaseal -> ${BIN_DIR}/omaseal.previous"
  echo "[dry-run] Would move ${BIN_DIR}/omaseal.new -> ${BIN_DIR}/omaseal"
  echo "[dry-run] Would install plugin (manifest.json + *.qml) -> ${PLUGIN_DIR}"
  echo "[dry-run] Would install systemd unit -> ${HOME}/.config/systemd/user/omaseal-lockwatch.service"
  exit 0
fi

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

curl -fsSL -o "${TMPDIR}/${TARBALL}" "$DOWNLOAD_URL" || {
  echo "Download failed: ${DOWNLOAD_URL}" >&2
  exit 1
}

echo "${EXPECTED_SHA256}  ${TMPDIR}/${TARBALL}" | sha256sum -c - || {
  echo "Checksum verification failed against the pinned digest for ${OMASEAL_VERSION}." >&2
  exit 1
}
echo "Checksum verified against pinned digest (${OMASEAL_VERSION})."

# Signature verification is an additional layer on top of the pinned digest.
# When OMASEAL_SIGNING_FINGERPRINT is set it is strict: gpg, the .asc asset,
# the key fetch, and the verification itself are all required, and any
# failure aborts. Without a fingerprint there is no pinned signer to check
# against, so the embedded digest alone is the binding.
if [[ -n "$OMASEAL_SIGNING_FINGERPRINT" ]]; then
  command -v gpg >/dev/null 2>&1 || {
    echo "OMASEAL_SIGNING_FINGERPRINT is set but gpg is unavailable." >&2
    exit 1
  }
  curl -fsSL -o "${TMPDIR}/sha256sums.txt" "$SUMS_URL" || {
    echo "Checksum file not found: ${SUMS_URL}" >&2
    exit 1
  }
  curl -fsSL -o "${TMPDIR}/sha256sums.txt.asc" "$SIG_URL" || {
    echo "Signature file not found: ${SIG_URL}" >&2
    exit 1
  }
  GNUPGHOME="$TMPDIR/omaseal-gnupg"
  mkdir -p "$GNUPGHOME"
  chmod 700 "$GNUPGHOME"
  export GNUPGHOME
  KEYRING="$TMPDIR/omaseal.gpg"
  gpg --batch --yes --no-default-keyring --keyring "$KEYRING" --keyserver "$OMASEAL_KEYSERVER" --recv-keys "$OMASEAL_SIGNING_FINGERPRINT" >/dev/null 2>&1 || {
    echo "Unable to fetch the OmaSeal release signing key from ${OMASEAL_KEYSERVER}." >&2
    exit 1
  }
  gpg --batch --yes --no-default-keyring --keyring "$KEYRING" --verify "${TMPDIR}/sha256sums.txt.asc" "${TMPDIR}/sha256sums.txt" >/dev/null 2>&1 || {
    echo "GPG signature verification failed: signature is not from the pinned OmaSeal signer." >&2
    exit 1
  }
  echo "GPG signature verified (fingerprint: $OMASEAL_SIGNING_FINGERPRINT)."
fi

mkdir -p "$BIN_DIR"
tar -xzf "${TMPDIR}/${TARBALL}" -C "$TMPDIR"

NEW_BIN="${BIN_DIR}/omaseal.new"
PREV_BIN="${BIN_DIR}/omaseal.previous"
OLD_BIN="${BIN_DIR}/omaseal"

cp "${TMPDIR}/omaseal-linux-${ARCH_NAME}/omaseal" "$NEW_BIN"
chmod +x "$NEW_BIN"

if ! "$NEW_BIN" --version >/dev/null; then
  echo "New binary failed --version check. Aborting upgrade." >&2
  rm -f "$NEW_BIN"
  exit 1
fi

if [[ -f "$OLD_BIN" ]]; then
  cp -f "$OLD_BIN" "$PREV_BIN"
fi

mv -f "$NEW_BIN" "$OLD_BIN"
echo "OmaSeal installed to ${OLD_BIN}"
echo "Previous binary kept at ${PREV_BIN} for rollback."

# Omarchy shell plugin — the tarball ships the QML + manifest; installing
# only the binary is how panel updates get missed. Overwrites in place;
# the panel picks up new files on next load.
STAGE_DIR="${TMPDIR}/omaseal-linux-${ARCH_NAME}"
if [[ -f "${STAGE_DIR}/manifest.json" ]]; then
  mkdir -p "$PLUGIN_DIR"
  cp "${STAGE_DIR}/manifest.json" "${STAGE_DIR}"/*.qml "$PLUGIN_DIR/"
  echo "Omarchy plugin updated in ${PLUGIN_DIR}"
else
  echo "NOTE: tarball has no plugin files — panel not updated." >&2
fi

# Lock-on-lock watcher unit — installed inert; enablement is the user's
# call per the unit's own comments.
if [[ -f "${STAGE_DIR}/units/omaseal-lockwatch.service" ]]; then
  UNIT_DIR="${HOME}/.config/systemd/user"
  mkdir -p "$UNIT_DIR"
  cp "${STAGE_DIR}/units/omaseal-lockwatch.service" "$UNIT_DIR/"
  echo "Lock watcher unit installed to ${UNIT_DIR}/omaseal-lockwatch.service"
  echo "  Enable with: systemctl --user daemon-reload && systemctl --user enable --now omaseal-lockwatch"
fi

# Omarchy post-update hook — refreshes the plugin (and binary, when install.sh
# is reachable) inside `omarchy update`. Inert on non-Omarchy boxes.
if [[ -f "${STAGE_DIR}/hooks/omaseal-plugin-update.hook" ]] && [[ -d "${HOME}/.config/omarchy" ]]; then
  HOOK_DIR="${HOME}/.config/omarchy/hooks/post-update.d"
  mkdir -p "$HOOK_DIR"
  cp "${STAGE_DIR}/hooks/omaseal-plugin-update.hook" "${HOOK_DIR}/omaseal-plugin-update"
  chmod +x "${HOOK_DIR}/omaseal-plugin-update"
  echo "Omarchy post-update hook installed to ${HOOK_DIR}/omaseal-plugin-update"
fi

if ! echo "$PATH" | tr ':' '\n' | grep -qx "$BIN_DIR"; then
  echo ""
  echo "NOTE: ${BIN_DIR} is not on your PATH. Add it to your shell profile:"
  echo "  export PATH=\"${BIN_DIR}:\$PATH\""
fi
