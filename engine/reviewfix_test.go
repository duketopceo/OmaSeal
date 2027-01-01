package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// replicaWithItems is a writable native store holding one item, about to be
// paired as a replica.
func replicaWithItems(t *testing.T) (*tailscaleTestEnv, *tailscaleRuntime, []byte) {
	t.Helper()
	e := newTailscaleTestEnv(t)
	e.newInitializedNative(t)
	oldTTY := stdinIsTTY
	stdinIsTTY = func() bool { return true }
	t.Cleanup(func() { stdinIsTTY = oldTTY })
	ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
	before, err := os.ReadFile(e.paths.storePath)
	if err != nil {
		t.Fatal(err)
	}
	return e, newReplicaRuntime(e, ns, true, nil), before
}

func storeBackups(t *testing.T, e *tailscaleTestEnv) []string {
	t.Helper()
	m, err := filepath.Glob(e.paths.storePath + ".before-replica-*")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestReplicaEnableRefusesStoreWithItems(t *testing.T) {
	e, rt, before := replicaWithItems(t)
	var buf bytes.Buffer
	err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica"}, &buf)
	if err == nil || !strings.Contains(err.Error(), "--replace-existing-store") {
		t.Fatalf("error = %v, want a refusal naming the flag", err)
	}
	cfg, err := loadConfig()
	if err != nil || cfg.Replica || cfg.TailscaleSync != nil {
		t.Fatalf("config changed: %+v %v", cfg, err)
	}
	if got, _ := os.ReadFile(e.paths.storePath); !bytes.Equal(got, before) {
		t.Fatal("store changed")
	}

	// An unreadable store is not known to be empty.
	if err := os.WriteFile(e.paths.storePath, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica"}, &buf); err == nil {
		t.Fatal("unreadable store must be refused")
	}
}

func TestReplicaEnableBacksUpStoreWhenToldTo(t *testing.T) {
	e, rt, before := replicaWithItems(t)
	var buf bytes.Buffer
	if err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica", "--replace-existing-store"}, &buf); err != nil {
		t.Fatalf("enable: %v\n%s", err, buf.String())
	}
	backups := storeBackups(t, e)
	if len(backups) != 1 || !strings.Contains(buf.String(), backups[0]) {
		t.Fatalf("backups = %v, progress:\n%s", backups, buf.String())
	}
	got, err := os.ReadFile(backups[0])
	if err != nil || !bytes.Equal(got, before) {
		t.Fatalf("backup differs from the store: %v", err)
	}
	if info, err := os.Stat(backups[0]); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("backup mode: %v %v", info, err)
	}
	// Already a replica: no flag needed and no second backup.
	if err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica"}, &buf); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if len(storeBackups(t, e)) != 1 {
		t.Fatal("re-enable made another backup")
	}

	// M1: after disable the store is writable, and the user is told about
	// the primary.
	buf.Reset()
	if err := disableTailscaleSyncWithRuntime(rt, nil, &buf); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"pushes are now refused", "on the primary", "recipients rm"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("disable output missing %q:\n%s", want, buf.String())
		}
	}
}

func TestReplicaEnvAloneIsNotAlreadyReplica(t *testing.T) {
	e, rt, before := replicaWithItems(t)
	t.Setenv("OMASEAL_REPLICA", "1")
	var buf bytes.Buffer
	err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica"}, &buf)
	if err == nil || !strings.Contains(err.Error(), "--replace-existing-store") {
		t.Fatalf("error = %v, want a refusal", err)
	}
	if got, _ := os.ReadFile(e.paths.storePath); !bytes.Equal(got, before) {
		t.Fatal("store changed")
	}
	if err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica", "--replace-existing-store"}, &buf); err != nil {
		t.Fatalf("enable: %v\n%s", err, buf.String())
	}
	if backups := storeBackups(t, e); len(backups) != 1 {
		t.Fatalf("backups = %v", backups)
	}
}

// Items written after the first check are caught by the one under store.lock.
func TestReplicaEnableRechecksItemsUnderLock(t *testing.T) {
	e, rt, before := replicaWithItems(t)
	if err := os.WriteFile(e.paths.storePath, []byte(`{"format":2,"items":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wrote := false
	rt.IsTTY = func() bool {
		if !wrote {
			wrote = true
			if err := os.WriteFile(e.paths.storePath, before, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return true
	}
	var buf bytes.Buffer
	err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica"}, &buf)
	if !wrote || err == nil || !strings.Contains(err.Error(), "--replace-existing-store") {
		t.Fatalf("wrote = %v, error = %v, want a refusal", wrote, err)
	}
	if cfg, err := loadConfig(); err != nil || cfg.Replica {
		t.Fatalf("config changed: %+v %v", cfg, err)
	}
}

func TestHermesDisableAcceptsAnotherSpellingOfTheHome(t *testing.T) {
	for _, enableViaLink := range []bool{true, false} {
		env := newHermesTestEnv(t)
		link := filepath.Join(env.home, "hermes-link")
		if err := os.Symlink(env.hermesHome, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		first, second := link, env.hermesHome
		if !enableViaLink {
			first, second = second, first
		}
		env.writeConfig(t, "model: m\n", 0o600)
		t.Setenv("HERMES_HOME", first)
		if code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "A=s/a", "--yes"); code != 0 {
			t.Fatal(stderr)
		}
		t.Setenv("HERMES_HOME", second)
		code, _, stderr := runFeatureCLI("disable", "hermes")
		if code != 0 || strings.Contains(stderr, "left ") || strings.Contains(stderr, "elsewhere") {
			t.Fatalf("via link %v: %d %s", enableViaLink, code, stderr)
		}
		if _, err := os.Stat(env.pluginDir()); !os.IsNotExist(err) {
			t.Fatalf("via link %v: plugin left behind: %v", enableViaLink, err)
		}
		if _, err := os.Stat(featureStatePath("hermes")); !os.IsNotExist(err) {
			t.Fatalf("via link %v: state left behind: %v", enableViaLink, err)
		}
	}
}

func TestTailscalePeersNamedByMagicDNS(t *testing.T) {
	peers, err := onlineTailscalePeers([]byte(`{"Peer":{
		"1":{"HostName":"nas","DNSName":"nas.tail.ts.net.","Online":true},
		"2":{"HostName":"nas","DNSName":"nas-1.tail.ts.net.","Online":true}
	}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 2 || peers[0].Host != "nas" || peers[1].Host != "nas-1" {
		t.Fatalf("peers = %+v", peers)
	}
}

func TestRecipientKeyShownBeforeRegistration(t *testing.T) {
	h := newPrimaryHarness(t)
	pub := testRecipientPub(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, pub, true, nil)
	var seenAtAdd, progress bytes.Buffer
	h.rt.AddRecipient = func(context.Context, string, string) error {
		seenAtAdd.WriteString(progress.String())
		return nil
	}
	if err := enableTailscaleSyncWithRuntime(h.rt, []string{"--role", "primary", "--hosts", "replica-b", "--yes"}, &progress); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(seenAtAdd.String(), pub) {
		t.Fatalf("key not printed before registration:\n%s", seenAtAdd.String())
	}
}

func TestPresenceReasonCarriesFullKey(t *testing.T) {
	stubPresence(t, false, nil, nil)
	var reason string
	guiPresenceConfirmFunc = func(_ context.Context, r string) error {
		reason = r
		return errPromptCancelled
	}
	newTailscaleTestEnv(t)
	pub := testRecipientPub(t)
	if err := addStoreRecipient(context.Background(), "replica", " "+pub+"\n"); !errors.Is(err, errPresenceDenied) {
		t.Fatalf("error = %v", err)
	}
	if !strings.Contains(reason, pub) {
		t.Fatalf("reason = %q, want the key %s", reason, pub)
	}
	reason = ""
	if err := addStoreRecipient(context.Background(), "replica", "not a key"); err == nil || reason != "" {
		t.Fatalf("invalid key reached the prompt: %v %q", err, reason)
	}
}

func TestDroppedSyncHostsAreNamed(t *testing.T) {
	h := newPrimaryHarness(t)
	b, c := testRecipientPub(t), testRecipientPub(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, b, true, nil)
	h.sshDocs["replica-c"] = remoteDocJSON(t, c, true, nil)
	h.rt.AddRecipient = func(_ context.Context, name, pub string) error {
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		cfg.Recipients = append(cfg.Recipients, namedRecipient{Name: name, Pubkey: pub})
		return saveConfig(cfg)
	}
	if _, err := h.enable("--role", "primary", "--hosts", "replica-b,replica-c", "--yes"); err != nil {
		t.Fatal(err)
	}
	var warn bytes.Buffer
	warnRemovedSyncHost(&warn, "replica-c")
	if !strings.Contains(warn.String(), "sync will fail") {
		t.Fatalf("no warning for a listed host: %q", warn.String())
	}
	progress, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(progress, "omaseal recipients rm replica-c") {
		t.Fatalf("dropped host not named:\n%s", progress)
	}
	if strings.Contains(progress, "rm replica-b") {
		t.Fatalf("kept host reported as dropped:\n%s", progress)
	}
}

func TestTailscalePrimaryRejectsControlCharacterPaths(t *testing.T) {
	h := newPrimaryHarness(t)
	t.Setenv("XDG_STATE_HOME", h.env.home+"/state\n[Service]")
	h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	_, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes")
	if err == nil || !strings.Contains(err.Error(), "control character") {
		t.Fatalf("error = %v", err)
	}
}

func TestPreflightExplainsHostKeyAndDropsEscapes(t *testing.T) {
	h := newPrimaryHarness(t)
	h.rt.Run = func(string, ...string) ([]byte, []byte, error) {
		return nil, []byte("\x1b]0;owned\x07\u009b2JHost key verification failed.\r\n"), errors.New("exit status 255")
	}
	_, err := preflightReplicaHosts(h.rt, []string{"replica-b"}, "")
	if err == nil || !strings.Contains(err.Error(), "ssh-keygen -lf") {
		t.Fatalf("error = %v", err)
	}
	if strings.ContainsAny(err.Error(), "\x1b\x07\u009b\r") {
		t.Fatalf("control characters passed through: %q", err.Error())
	}
}

func TestHermesDisableBacksUpConfig(t *testing.T) {
	env := newHermesTestEnv(t)
	body := "model: m\nplugins:\n  enabled:\n    - omaseal\nsecrets:\n  omaseal:\n    enabled: true\n    timeout_seconds: 5 # by hand\n    env:\n      A: s/a\n"
	env.writeConfig(t, body, 0o640)
	code, _, stderr := runFeatureCLI("disable", "hermes")
	if code != 0 {
		t.Fatal(stderr)
	}
	m, err := filepath.Glob(env.configPath + ".omaseal-bak-*")
	if err != nil || len(m) != 1 || !strings.Contains(stderr, m[0]) {
		t.Fatalf("backup = %v %v\n%s", m, err, stderr)
	}
	got, err := os.ReadFile(m[0])
	if err != nil || string(got) != body {
		t.Fatalf("backup content: %v %q", err, got)
	}
	if info, err := os.Stat(m[0]); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o640) {
		t.Fatalf("backup mode: %v %v", info, err)
	}
	// Nothing to remove, nothing to back up.
	if code, _, stderr := runFeatureCLI("disable", "hermes"); code != 0 {
		t.Fatal(stderr)
	}
	if m, _ := filepath.Glob(env.configPath + ".omaseal-bak-*"); len(m) != 1 {
		t.Fatalf("backups = %v", m)
	}
}

func TestHermesDisableLeavesOtherHomesAlone(t *testing.T) {
	env := newHermesTestEnv(t)
	homeB := filepath.Join(env.home, "hermes-b")
	if err := os.MkdirAll(homeB, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, home := range []string{env.hermesHome, homeB} {
		t.Setenv("HERMES_HOME", home)
		if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte("model: m\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "A=s/a", "--yes"); code != 0 {
			t.Fatal(stderr)
		}
	}
	code, _, stderr := runFeatureCLI("disable", "hermes")
	if code != 0 || !strings.Contains(stderr, env.configPath) {
		t.Fatalf("disable B: %d %s", code, stderr)
	}
	pluginA := filepath.Join(env.pluginDir(), "plugin.yaml")
	if _, err := os.Stat(pluginA); err != nil {
		t.Fatalf("home A lost its plugin: %v", err)
	}
	if _, err := os.Stat(filepath.Join(homeB, "plugins", "omaseal", "plugin.yaml")); !os.IsNotExist(err) {
		t.Fatalf("home B kept its plugin: %v", err)
	}
	t.Setenv("HERMES_HOME", env.hermesHome)
	if code, _, stderr := runFeatureCLI("disable", "hermes"); code != 0 {
		t.Fatal(stderr)
	}
	if _, err := os.Stat(pluginA); !os.IsNotExist(err) {
		t.Fatalf("home A's plugin is no longer owned: %v", err)
	}
	if _, err := os.Stat(featureStatePath("hermes")); !os.IsNotExist(err) {
		t.Fatalf("state left behind: %v", err)
	}
}

func TestHermesDisableDoesNotFollowPluginSymlinkToAnotherHome(t *testing.T) {
	env := newHermesTestEnv(t)
	env.writeConfig(t, "model: m\n", 0o600)
	if code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "A=s/a", "--yes"); code != 0 {
		t.Fatal(stderr)
	}
	homeB := filepath.Join(env.home, "hermes-b")
	if err := os.MkdirAll(filepath.Join(homeB, "plugins"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env.pluginDir(), filepath.Join(homeB, "plugins", "omaseal")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(homeB, "config.yaml"), []byte("plugins:\n  enabled: [omaseal]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HERMES_HOME", homeB)
	if code, _, stderr := runFeatureCLI("disable", "hermes"); code != 0 {
		t.Fatal(stderr)
	}
	if _, err := os.Stat(filepath.Join(env.pluginDir(), "plugin.yaml")); err != nil {
		t.Fatalf("home A lost its plugin: %v", err)
	}
}

func TestHermesYAMLRefusesAmbiguousDocuments(t *testing.T) {
	mappings := []hermesEnvMapping{{Name: "A", Ref: "s/a"}}
	for name, body := range map[string]string{
		"two plugins keys":  "plugins:\n  enabled:\n    - x\nplugins:\n  enabled:\n    - y\n",
		"two secrets keys":  "secrets:\n  a: 1\nsecrets:\n  b: 2\n",
		"two enabled keys":  "plugins:\n  enabled:\n    - x\n  enabled:\n    - y\n",
		"two omaseal keys":  "secrets:\n  omaseal:\n    enabled: true\n  omaseal:\n    enabled: false\n",
		"two env names":     "secrets:\n  omaseal:\n    env:\n      A: s/a\n      A: s/b\n",
		"merge in plugins":  "d: &d\n  enabled: [other]\nplugins:\n  <<: *d\n",
		"merge at the root": "d: &d\n  plugins:\n    enabled: [other]\n<<: *d\n",
		"merge in secrets":  "d: &d\n  omaseal:\n    enabled: true\nsecrets:\n  <<: *d\n",
		"merge in omaseal":  "d: &d\n  env:\n    B: s/b\nsecrets:\n  omaseal:\n    <<: *d\n",
	} {
		if out, err := enableHermesYAML([]byte(body), mappings); err == nil {
			t.Errorf("%s: accepted:\n%s", name, out)
		}
		if strings.HasPrefix(name, "two ") {
			if out, err := disableHermesYAML([]byte(body)); err == nil {
				t.Errorf("%s: disable accepted:\n%s", name, out)
			}
		}
	}
	// Merge keys elsewhere are not this editor's business.
	if _, err := enableHermesYAML([]byte("d: &d\n  a: 1\nother:\n  <<: *d\n"), mappings); err != nil {
		t.Fatalf("unrelated merge key: %v", err)
	}
	out, err := enableHermesYAML([]byte("plugins:\n  enabled: [other,]\n"), mappings)
	if err != nil || !strings.Contains(string(out), "enabled: [other, omaseal]") {
		t.Fatalf("trailing comma: %v\n%s", err, out)
	}
}

func TestExpandUserPathMatchesThePlugin(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	old := lookupUserHome
	t.Cleanup(func() { lookupUserHome = old })
	other := t.TempDir()
	lookupUserHome = func(name string) (string, error) {
		if name == "alice" {
			return other, nil
		}
		return "", errors.New("no such user")
	}
	for in, want := range map[string]string{
		"~":                   home,
		"~/bin/omaseal":       filepath.Join(home, "bin", "omaseal"),
		"~alice/bin/omaseal":  filepath.Join(other, "bin", "omaseal"),
		"~nobody/bin/omaseal": "~nobody/bin/omaseal",
		"/usr/bin/omaseal":    "/usr/bin/omaseal",
	} {
		if got := expandUserPath(in); got != want {
			t.Errorf("expandUserPath(%q) = %q, want %q", in, got, want)
		}
	}
	// And status uses it.
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.WriteFile(filepath.Join(other, "omaseal"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, detail := hermesBinary("~alice/omaseal"); !ok {
		t.Fatalf("~alice binary_path: %s", detail)
	}
}

func TestHermesStatusMatchesWhatThePluginLoads(t *testing.T) {
	env := newHermesTestEnv(t)
	env.writeConfig(t, "model: m\n", 0o600)
	if code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "A=s/a", "--yes"); code != 0 {
		t.Fatal(stderr)
	}
	enabled, err := os.ReadFile(env.configPath)
	if err != nil {
		t.Fatal(err)
	}
	status := func(old, new string) featureStatus {
		t.Helper()
		body := strings.Replace(string(enabled), old, new, 1)
		if body == string(enabled) {
			t.Fatalf("%q not in config:\n%s", old, enabled)
		}
		env.writeConfig(t, body, 0o600)
		_, stdout, _ := runFeatureCLI("status", "hermes", "--json")
		return decodeFeatureStatus(t, stdout)
	}

	if st := status(`A: "s/a"`, "A: broken"); st.Enabled {
		t.Errorf("invalid mapping counted as usable: %+v", st)
	}
	if st := status("    - omaseal\n", "    - omaseal\n  disabled:\n    - omaseal\n"); st.Enabled {
		t.Errorf("disabled plugin reported enabled: %+v", st)
	}
	// A configured binary that is not there is not replaced by PATH.
	if st := status("    env:\n", "    binary_path: "+env.home+"/nope\n    env:\n"); st.Enabled {
		t.Errorf("bad binary_path reported enabled: %+v", st)
	}
	// A good one works without omaseal on PATH.
	other := filepath.Join(env.home, "elsewhere")
	if err := os.WriteFile(other, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	if st := status("    env:\n", "    binary_path: "+other+"\n    env:\n"); !st.Enabled && runtime.GOOS != "windows" {
		t.Errorf("good binary_path reported broken: %+v", st)
	}

	// The broken reference can be repaired by naming it again.
	t.Setenv("PATH", env.binDir)
	env.writeConfig(t, strings.Replace(string(enabled), `A: "s/a"`, "A: broken", 1), 0o600)
	if code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "A=s/b", "--yes"); code != 0 {
		t.Fatalf("replace a broken mapping: %s", stderr)
	}
	if err := enableHermesFeature([]string{"--env", "B=s/b", "--yes"}, io.Discard); err != nil {
		t.Fatalf("enable after repair: %v", err)
	}
}
