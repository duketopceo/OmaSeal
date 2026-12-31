# Sourced by the harnesses. The Blood session directory is fixed per user
# (/run/user/<uid> or /dev/shm), so on Linux they re-run inside a private mount
# namespace with empty /run/user, /dev/shm and /tmp. Nothing they do can reach a
# real session.
if [ "$(uname -s)" = Linux ]; then
  if [ "${OMASEAL_ISOLATED:-}" != 1 ]; then
    exec unshare --map-current-user --keep-caps -m env OMASEAL_ISOLATED=1 bash -c '
      set -e
      if [ -d /run/user ]; then mount -t tmpfs tmpfs /run/user; else mount -t tmpfs tmpfs /run; mkdir /run/user; fi
      mount -t tmpfs tmpfs /dev/shm
      case "${TMPDIR:-/tmp}" in /tmp|/tmp/*) mount -t tmpfs tmpfs /tmp; unset TMPDIR ;; esac
      mkdir -m 700 "/run/user/$(id -u)"
      : > /run/user/.omaseal-isolated
      # Drop the mount capabilities again: they would override file modes and
      # hide permission failures.
      exec setpriv --ambient-caps=-all --inh-caps=-all bash "$0" "$@"' "$0" "$@"
  fi
  [ -e /run/user/.omaseal-isolated ] || { echo "FAIL: not in a private namespace; refusing to run"; exit 1; }
fi

# with_bind <source> <target> <command...>: runs the command, without
# capabilities, in a further namespace where source is mounted over target.
with_bind() {
  unshare --map-current-user --keep-caps -m bash -c '
    mount --bind "$1" "$2" || exit 97
    shift 2
    exec setpriv --ambient-caps=-all --inh-caps=-all "$@"' _ "$@"
}
