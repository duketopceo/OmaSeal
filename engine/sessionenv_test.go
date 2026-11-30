//go:build !windows

package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// withLoginBase points the recovery seams at a temp /run/user and clears
// both variables (t.Setenv restores them after the test).
func withLoginBase(t *testing.T) (base string, uid int) {
	t.Helper()
	base = t.TempDir()
	uid = os.Getuid()
	oldBase, oldUID, oldGOOS := loginRuntimeBase, sessionEnvUID, sessionEnvGOOS
	loginRuntimeBase = base
	sessionEnvUID = func() int { return uid }
	sessionEnvGOOS = "linux"
	t.Cleanup(func() { loginRuntimeBase, sessionEnvUID, sessionEnvGOOS = oldBase, oldUID, oldGOOS })
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	os.Unsetenv("XDG_RUNTIME_DIR")
	os.Unsetenv("DBUS_SESSION_BUS_ADDRESS")
	return base, uid
}

func makeUserDir(t *testing.T, base string, uid int, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(base, strconv.Itoa(uid))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	return dir
}

func listenSocket(t *testing.T, path string) {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("unix socket unavailable: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
}

func TestSessionEnvLeavesSetVariablesAlone(t *testing.T) {
	withLoginBase(t)
	t.Setenv("XDG_RUNTIME_DIR", "/custom/runtime")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/custom/bus")
	st := recoverSessionEnv()
	if st.runtimeDir != sessionEnvFromEnv || st.bus != sessionEnvFromEnv {
		t.Fatalf("state = %+v, want env/env", st)
	}
	if got := os.Getenv("XDG_RUNTIME_DIR"); got != "/custom/runtime" {
		t.Fatalf("XDG_RUNTIME_DIR overwritten: %q", got)
	}
	if got := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); got != "unix:path=/custom/bus" {
		t.Fatalf("DBUS_SESSION_BUS_ADDRESS overwritten: %q", got)
	}
}

func TestSessionEnvFallsBackToOwnedLoginDirAndBus(t *testing.T) {
	base, uid := withLoginBase(t)
	dir := makeUserDir(t, base, uid, 0o700)
	listenSocket(t, filepath.Join(dir, "bus"))
	st := recoverSessionEnv()
	if st.runtimeDir != sessionEnvFallback || st.bus != sessionEnvFallback {
		t.Fatalf("state = %+v, want fallback/fallback", st)
	}
	if got := os.Getenv("XDG_RUNTIME_DIR"); got != dir {
		t.Fatalf("XDG_RUNTIME_DIR = %q, want %q", got, dir)
	}
	if got := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); got != "unix:path="+filepath.Join(dir, "bus") {
		t.Fatalf("DBUS_SESSION_BUS_ADDRESS = %q", got)
	}
}

func TestSessionEnvMissingUserDirIsUnreachable(t *testing.T) {
	withLoginBase(t)
	st := recoverSessionEnv()
	if st.runtimeDir != sessionEnvUnreachable || st.bus != sessionEnvUnreachable {
		t.Fatalf("state = %+v, want unreachable/unreachable", st)
	}
	if os.Getenv("XDG_RUNTIME_DIR") != "" {
		t.Fatal("XDG_RUNTIME_DIR set despite no usable dir")
	}
}

func TestSessionEnvRefusesGroupWritableDir(t *testing.T) {
	base, uid := withLoginBase(t)
	makeUserDir(t, base, uid, 0o770)
	if st := recoverSessionEnv(); st.runtimeDir != sessionEnvUnreachable {
		t.Fatalf("group-writable dir accepted: %+v", st)
	}
}

func TestSessionEnvRefusesSymlinkedDir(t *testing.T) {
	base, uid := withLoginBase(t)
	real := t.TempDir()
	if err := os.Symlink(real, filepath.Join(base, strconv.Itoa(uid))); err != nil {
		t.Fatal(err)
	}
	if st := recoverSessionEnv(); st.runtimeDir != sessionEnvUnreachable {
		t.Fatalf("symlinked dir accepted: %+v", st)
	}
}

func TestSessionEnvRefusesNonSocketBus(t *testing.T) {
	base, uid := withLoginBase(t)
	dir := makeUserDir(t, base, uid, 0o700)
	if err := os.WriteFile(filepath.Join(dir, "bus"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	st := recoverSessionEnv()
	if st.runtimeDir != sessionEnvFallback || st.bus != sessionEnvUnreachable {
		t.Fatalf("state = %+v, want fallback/unreachable", st)
	}
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" {
		t.Fatal("bus address set for a regular file")
	}
}

func TestSessionEnvNoLogindIsNotApplicable(t *testing.T) {
	withLoginBase(t)
	loginRuntimeBase = filepath.Join(t.TempDir(), "absent")
	if st := recoverSessionEnv(); st.runtimeDir != sessionEnvNotApplicable {
		t.Fatalf("no logind: %+v, want not applicable", st)
	}
}

func TestSessionEnvNonLinuxIsNotApplicable(t *testing.T) {
	withLoginBase(t)
	sessionEnvGOOS = "darwin"
	if st := recoverSessionEnv(); st.runtimeDir != sessionEnvNotApplicable || st.bus != sessionEnvNotApplicable {
		t.Fatalf("darwin: %+v, want not applicable for both", st)
	}
	sessionEnv = recoverSessionEnv()
	t.Cleanup(func() { sessionEnv = sessionEnvState{} })
	if r := checkSessionEnv(); !r.ok {
		t.Fatalf("doctor must not warn off Linux: %+v", r)
	}
}

func TestDoctorReportsSessionEnv(t *testing.T) {
	old := sessionEnv
	t.Cleanup(func() { sessionEnv = old })

	sessionEnv = sessionEnvState{runtimeDir: sessionEnvFallback, bus: sessionEnvFromEnv}
	r := checkSessionEnv()
	if !r.ok || !strings.Contains(r.message, "runtime dir: login-session fallback") || !strings.Contains(r.message, "session bus: env") {
		t.Fatalf("fallback row = %+v", r)
	}

	sessionEnv = sessionEnvState{runtimeDir: sessionEnvUnreachable, bus: sessionEnvUnreachable}
	r = checkSessionEnv()
	if r.ok || !r.optional || !strings.Contains(r.message, "unreachable") || !strings.Contains(r.message, "XDG_RUNTIME_DIR") {
		t.Fatalf("unreachable row = %+v", r)
	}
}
