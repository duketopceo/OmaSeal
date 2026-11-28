#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=false
PREFIX="${HOME}/.local"
BIN_DIR="${PREFIX}/bin"
UNIT_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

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
OMASEAL_VERSION="v0.5.0"
OMASEAL_SIGNING_FINGERPRINT="${OMASEAL_SIGNING_FINGERPRINT:-}"
OMASEAL_KEYSERVER="${OMASEAL_KEYSERVER:-keyserver.ubuntu.com}"

ARCH=$(uname -m)
case "$ARCH" in
  x86_64)
    ARCH_NAME=x86_64
    EXPECTED_SHA256="c169eed802e417309df28a0273ca8219c233dd6adee9cb842434927af582d7f9"
    ;;
  aarch64|arm64)
    ARCH_NAME=aarch64
    EXPECTED_SHA256="9dc66171223ce45e0e593cca597dc359a05725ba58437f9307fe84ce50cb8e63"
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
  echo "[dry-run] If run from a repo checkout: would install contrib/omaseal-lock-watch to ${BIN_DIR}"
  echo "[dry-run] and the lock-watch and login-unlock user units to ${UNIT_DIR}, then enable them (not start)"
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

# Screen-lock watcher and login unlock unit. They ship in the repo, not in the
# release tarball, so they are installed only when this script runs from a
# checkout. Units are enabled, never started: starting the login unit would
# prompt for the passphrase during install. Re-running is idempotent.
if [[ -f "${SCRIPT_DIR}/contrib/omaseal-lock-watch" ]]; then
  install -Dm755 "${SCRIPT_DIR}/contrib/omaseal-lock-watch" "${BIN_DIR}/omaseal-lock-watch"
  mkdir -p "$UNIT_DIR"
  sed "s|^ExecStart=.*|ExecStart=${BIN_DIR}/omaseal-lock-watch|" \
    "${SCRIPT_DIR}/contrib/omaseal-lock-watch.service" >"${UNIT_DIR}/omaseal-lock-watch.service"
  sed "s|^ExecStart=.*|ExecStart=-${BIN_DIR}/omaseal agent unlock|" \
    "${SCRIPT_DIR}/contrib/omaseal-login-unlock.service" >"${UNIT_DIR}/omaseal-login-unlock.service"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload || true
    systemctl --user enable omaseal-lock-watch.service omaseal-login-unlock.service ||
      echo "NOTE: could not enable the user units; run: systemctl --user enable omaseal-lock-watch.service omaseal-login-unlock.service"
    echo "Enabled omaseal-lock-watch.service and omaseal-login-unlock.service (they start at your next login)."
    echo "If you run a hand-installed lock watcher, remove it so two are not running."
  fi
else
  echo "Skipping lock watcher and login unlock units (run install.sh from a repo checkout to install them)."
fi

if ! echo "$PATH" | tr ':' '\n' | grep -qx "$BIN_DIR"; then
  echo ""
  echo "NOTE: ${BIN_DIR} is not on your PATH. Add it to your shell profile:"
  echo "  export PATH=\"${BIN_DIR}:\$PATH\""
fi
