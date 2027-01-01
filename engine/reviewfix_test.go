package main

import (
	"bytes"
	"context"
	"errors"
	"filippo.io/age"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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
	if !strings.Contains(warn.String(), "still a sync target") {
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

// A store instance made before replica setup must not write after it.
func TestStaleWriterHonoursCommittedReplicaMode(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("OMASEAL_REPLICA", "")
	s, dir := nativeTestStore(t)
	initNative(t, s, "pass")
	before := fileDigest(t, filepath.Join(dir, nativeStoreFile))
	if err := saveConfig(omasealConfig{Replica: true}); err != nil {
		t.Fatal(err)
	}
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	for name, write := range map[string]func() error{
		"set":    func() error { return s.Set("svc", "new", "v") },
		"delete": func() error { return s.Delete("svc", "acct") },
		"purge":  func() error { return s.Purge("svc", "acct") },
		"rotate": func() error { return s.addRecipient("r", other.Recipient().String()) },
	} {
		if err := write(); !errors.Is(err, errReplicaReadOnly) {
			t.Errorf("%s = %v, want read-only", name, err)
		}
	}
	if fileDigest(t, filepath.Join(dir, nativeStoreFile)) != before {
		t.Fatal("store changed")
	}
}

func TestRotationRefusesStaleRecipientList(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	s, dir := nativeTestStore(t)
	initNative(t, s, "pass")
	keys := make([]string, 2)
	for i := range keys {
		id, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = id.Recipient().String()
	}
	other := newNativeStoreAt(dir, s.runtimeDir)
	other.prompt = s.prompt
	if err := other.addRecipient("first", keys[0]); err != nil {
		t.Fatal(err)
	}
	// s still holds the empty list it loaded before "first" was added.
	if err := s.rotateTo([]namedRecipient{{Name: "second", Pubkey: keys[1]}}); err == nil {
		t.Fatal("rotation from a stale list must be refused")
	}
	if err := s.loadExtra(); err != nil || len(s.extra) != 1 || s.extra[0].Name != "first" {
		t.Fatalf("recipients = %v %v", s.extra, err)
	}
}

func TestNoNewIdentityBesidePublicKey(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	s, dir := nativeTestStore(t)
	initNative(t, s, "pass")
	if err := os.Remove(filepath.Join(dir, nativeIdentityFile)); err != nil {
		t.Fatal(err)
	}
	before := fileDigest(t, filepath.Join(dir, nativePubFile))
	fresh := newNativeStoreAt(dir, t.TempDir())
	fresh.prompt = s.prompt
	if err := fresh.Set("svc", "x", "v"); err == nil {
		t.Fatal("a new identity was created over the existing public key")
	}
	if _, err := os.Stat(filepath.Join(dir, nativeIdentityFile)); !os.IsNotExist(err) {
		t.Fatalf("identity written: %v", err)
	}
	if fileDigest(t, filepath.Join(dir, nativePubFile)) != before {
		t.Fatal("public key replaced")
	}
}

func TestReplicaEnableRefusesKeychainOnlyIdentity(t *testing.T) {
	for _, pubPresent := range []bool{true, false} {
		e := newTailscaleTestEnv(t)
		oldTTY := stdinIsTTY
		stdinIsTTY = func() bool { return true }
		t.Cleanup(func() { stdinIsTTY = oldTTY })
		// As on macOS with backend=keychain: no identity.age on disk.
		kc := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
		kc.ids = newKeychainHolder(newMemKeyring(), e.paths.storeDir)
		initNative(t, kc, "kc-pass")
		pubPath := filepath.Join(e.paths.storeDir, nativePubFile)
		if !pubPresent {
			if err := os.Remove(pubPath); err != nil {
				t.Fatal(err)
			}
			if err := saveConfig(omasealConfig{Backend: "keychain"}); err != nil {
				t.Fatal(err)
			}
		}
		pub, _ := os.ReadFile(pubPath)
		before := fileDigest(t, e.paths.storePath)
		ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
		ns.prompt = kc.prompt
		var buf bytes.Buffer
		err := enableTailscaleSyncWithRuntime(newReplicaRuntime(e, ns, true, nil), []string{"--role", "replica", "--replace-existing-store"}, &buf)
		if err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Fatalf("pub %v: error = %v", pubPresent, err)
		}
		if got, _ := os.ReadFile(pubPath); !bytes.Equal(got, pub) || fileDigest(t, e.paths.storePath) != before {
			t.Fatalf("pub %v: key or store changed", pubPresent)
		}
		if _, err := os.Stat(filepath.Join(e.paths.storeDir, nativeIdentityFile)); !os.IsNotExist(err) {
			t.Fatalf("pub %v: identity created", pubPresent)
		}
	}
}

// disable waits for whoever holds store.lock, such as a push.
func TestReplicaDisableWaitsForStoreLock(t *testing.T) {
	e, rt, _ := replicaWithItems(t)
	var buf bytes.Buffer
	if err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica", "--replace-existing-store"}, &buf); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(e.paths.storeDir, nativeLockFile), os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := lockFile(lock, lockExclusive); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- disableTailscaleSyncWithRuntime(rt, nil, io.Discard) }()
	select {
	case err := <-done:
		t.Fatalf("disable did not wait for the lock: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := unlockFile(lock); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestHermesUpgradeAcceptsAnotherSpellingOfTheHome(t *testing.T) {
	env := newHermesTestEnv(t)
	link := filepath.Join(env.home, "hermes-link")
	if err := os.Symlink(env.hermesHome, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	env.writeConfig(t, "model: m\n", 0o600)
	t.Setenv("HERMES_HOME", link)
	if code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "A=s/a", "--yes"); code != 0 {
		t.Fatal(stderr)
	}
	// An older managed file, recorded under the link spelling.
	path := filepath.Join(hermesPluginPathAt(link), "__init__.py")
	old := []byte("# old managed plugin\n")
	if err := os.WriteFile(path, old, 0o644); err != nil {
		t.Fatal(err)
	}
	st := mustFeatureState("hermes")
	st.Files[path] = bytesSHA256(old)
	if err := saveFeatureState("hermes", st); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HERMES_HOME", env.hermesHome)
	_, stdout, _ := runFeatureCLI("status", "hermes", "--json")
	if !strings.Contains(stdout, "outdated managed plugin files") {
		t.Fatalf("status: %s", stdout)
	}
	if code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "A=s/a", "--yes"); code != 0 {
		t.Fatal(stderr)
	}
	want, err := hermesEmbeddedFile("__init__.py")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, want) {
		t.Fatal("plugin not upgraded")
	}
}

func TestHermesYAMLKeepsQuotedPluginNames(t *testing.T) {
	const body = "plugins:\n  enabled: [\"123\", 'true', other, 7]\n"
	on, err := enableHermesYAML([]byte(body), []hermesEnvMapping{{Name: "A", Ref: "s/a"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "enabled: [\"123\", 'true', other, 7, omaseal]"; !strings.Contains(string(on), want) {
		t.Fatalf("enable:\n%s", on)
	}
	off, err := disableHermesYAML(on)
	if err != nil {
		t.Fatal(err)
	}
	if want := "enabled: [\"123\", 'true', other, 7]"; !strings.Contains(string(off), want) {
		t.Fatalf("disable:\n%s", off)
	}
}

func TestRemovedSyncHostWarningAndHostKeyHint(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := saveConfig(omasealConfig{TailscaleSync: &tailscaleSyncConfig{Role: "primary", Hosts: []string{"b"}}}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	warnRemovedSyncHost(&buf, "b")
	if !strings.Contains(buf.String(), "cannot read") || strings.Contains(buf.String(), "so sync will fail") {
		t.Fatalf("warning: %s", buf.String())
	}
	if hint := sshHostKeyHint("b", "Host key verification failed"); !strings.Contains(hint, "sshHostKeys") {
		t.Fatalf("hint: %s", hint)
	}
}

func TestBackupRestoreDoesNotReplaceDifferentFile(t *testing.T) {
	home := t.TempDir()
	src := filepath.Join(home, "identity.age")
	if err := os.WriteFile(src, []byte("from backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	plain, err := buildBackupTar(map[string]backupMember{"native/identity.age": {src: src, require: true}})
	if err != nil {
		t.Fatal(err)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := encryptBackup(plain, []string{id.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(home, "b.omaseal-backup")
	if err := os.WriteFile(backup, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(home, "to", "native", "identity.age")
	if err := os.MkdirAll(filepath.Dir(live), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(live, []byte("live identity"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"backup", "restore", backup, "--identity", id.String(), "--to", filepath.Join(home, "to")}
	if r := runBinaryHome(t, home, "", nil, args...); r.code == 0 || !strings.Contains(r.stderr, "--force") {
		t.Fatalf("restore: %d %s", r.code, r.stderr)
	}
	if got, _ := os.ReadFile(live); string(got) != "live identity" {
		t.Fatalf("identity replaced: %q", got)
	}
	if r := runBinaryHome(t, home, "", nil, append(args, "--force")...); r.code != 0 {
		t.Fatalf("forced restore: %d %s", r.code, r.stderr)
	}
}

// countEnabledOmaSeal counts the entries of plugins.enabled, inline or block,
// that decode to omaseal.
func countEnabledOmaSeal(t *testing.T, data []byte) int {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	start, end, _, _, found, err := topKeyRange(lines, "plugins")
	if err != nil || !found {
		t.Fatalf("no plugins map (%v):\n%s", err, data)
	}
	idx, last, inline, _, found, err := childKeyRange(lines, start+1, end, 2, "enabled")
	if err != nil || !found {
		t.Fatalf("no plugins.enabled (%v):\n%s", err, data)
	}
	items, isInline, err := parseInlineYAMLList(inline)
	if err != nil {
		t.Fatal(err)
	}
	if !isInline {
		for _, line := range lines[idx+1 : last] {
			if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "-"); ok {
				value, _ := splitYAMLComment(rest)
				items = append(items, value)
			}
		}
	}
	n := 0
	for _, item := range items {
		if stripYAMLScalar(item) == "omaseal" {
			n++
		}
	}
	return n
}

// Every spelling of the omaseal entry counts, inline or in a block list.
func TestHermesOmaSealEntryInAnyQuoting(t *testing.T) {
	for _, entry := range []string{"omaseal", `"omaseal"`, "'omaseal'"} {
		for _, list := range []string{"[" + entry + "]", "\n    - " + entry} {
			env := newHermesTestEnv(t)
			env.writeConfig(t, "plugins:\n  enabled: "+list+"\n", 0o600)
			if code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "A=s/a", "--yes"); code != 0 {
				t.Fatalf("enable %q: %s", list, stderr)
			}
			raw, err := os.ReadFile(env.configPath)
			if err != nil || countEnabledOmaSeal(t, raw) != 1 {
				t.Fatalf("enable %q: want one omaseal entry:\n%s", list, raw)
			}
			_, stdout, _ := runFeatureCLI("status", "hermes", "--json")
			if got := decodeFeatureStatus(t, stdout); got.State != "enabled" {
				t.Fatalf("status %q: %+v", list, got)
			}
			if code, _, stderr := runFeatureCLI("disable", "hermes"); code != 0 {
				t.Fatalf("disable %q: %s", list, stderr)
			}
			raw, err = os.ReadFile(env.configPath)
			if err != nil || strings.Contains(string(raw), "omaseal") {
				t.Fatalf("disable %q left the entry:\n%s", list, raw)
			}

			view, err := parseHermesSecretView([]byte("plugins:\n  enabled: [omaseal]\n  disabled: " + list + "\n"))
			if err != nil || !view.PluginDisabled {
				t.Fatalf("disabled %q not seen: %+v %v", list, view, err)
			}
		}
	}
}
