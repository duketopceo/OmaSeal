package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

type tailscaleTestEnv struct {
	home       string
	paths      tailscalePaths
	runtimeDir string
}

func newTailscaleTestEnv(t *testing.T) *tailscaleTestEnv {
	t.Helper()
	home := t.TempDir()
	runtimeDir := filepath.Join(home, ".run")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".state"))
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	t.Setenv("OMASEAL_REPLICA", "")
	return &tailscaleTestEnv{
		home:       home,
		paths:      tailscalePathsForHome(home),
		runtimeDir: runtimeDir,
	}
}

func (e *tailscaleTestEnv) newInitializedNative(t *testing.T) *nativeStore {
	t.Helper()
	ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
	ns.prompt = func(string) (string, error) { return "primary-pass", nil }
	oldTTY := stdinIsTTY
	stdinIsTTY = func() bool { return true }
	err := ns.Set("svc", "seed", "seed-value")
	stdinIsTTY = oldTTY
	if err != nil {
		t.Fatalf("initialize primary native store: %v", err)
	}
	return ns
}

type primaryHarness struct {
	env             *tailscaleTestEnv
	ns              *nativeStore
	rt              *tailscaleRuntime
	pub             string
	sshDocs         map[string][]byte
	missing         map[string]bool
	calls           []string
	adds            []replicaHostPair
	onAdd           func(name, pub string) error
	onRun           func(name string, args ...string)
	tty             bool
	promptAnswers   []string
	confirm         bool
	systemctlErr    error
	systemctlErrFor func(args []string) error
	serviceStatus   string
	workerStatus    string
	tailscaleJSON   []byte
	tailscaleError  error
}

func newPrimaryHarness(t *testing.T) *primaryHarness {
	t.Helper()
	env := newTailscaleTestEnv(t)
	ns := env.newInitializedNative(t)
	pub, err := ns.localPubString()
	if err != nil {
		t.Fatalf("local public key: %v", err)
	}
	h := &primaryHarness{
		env:     env,
		ns:      ns,
		pub:     pub,
		sshDocs: map[string][]byte{},
		missing: map[string]bool{},
	}
	h.rt = &tailscaleRuntime{
		GOOS: "linux",
		Run: func(name string, args ...string) ([]byte, []byte, error) {
			h.calls = append(h.calls, name+" "+strings.Join(args, " "))
			if h.onRun != nil {
				h.onRun(name, args...)
			}
			switch name {
			case "ssh":
				host := ""
				for i, a := range args {
					if a == "omaseal" && i > 0 {
						host = args[i-1]
						break
					}
				}
				if doc, ok := h.sshDocs[host]; ok {
					return doc, nil, nil
				}
				return nil, []byte("ssh: connect to host " + host + ": no route"), errors.New("exit status 255")
			case "systemctl":
				if h.systemctlErrFor != nil {
					if err := h.systemctlErrFor(args); err != nil {
						return nil, []byte("systemctl failed"), err
					}
				}
				if h.systemctlErr != nil {
					return nil, []byte("systemctl failed"), h.systemctlErr
				}
				if len(args) >= 2 && args[1] == "show" {
					status := h.workerStatus
					if status == "" {
						status = "LoadState=loaded\nActiveState=inactive\nResult=success\nExecMainStatus=0\n"
					}
					return []byte(status), nil, nil
				}
				if len(args) >= 2 && args[1] == "is-active" {
					status := h.serviceStatus
					if status == "" {
						status = "active"
					}
					return []byte(status + "\n"), nil, nil
				}
				return nil, nil, nil
			case "tailscale":
				if h.tailscaleError != nil {
					return nil, []byte("tailscale unavailable"), h.tailscaleError
				}
				if len(args) >= 2 && args[0] == "status" && args[1] == "--json" {
					return h.tailscaleJSON, nil, nil
				}
			}
			return nil, []byte("unexpected command " + name), errors.New("unexpected command")
		},
		LookPath: func(name string) (string, error) {
			if h.missing[name] {
				return "", errors.New("not found")
			}
			return "/usr/bin/" + name, nil
		},
		IsTTY: func() bool { return h.tty },
		Prompt: func(string) (string, error) {
			if len(h.promptAnswers) == 0 {
				return "", errors.New("unexpected prompt")
			}
			answer := h.promptAnswers[0]
			h.promptAnswers = h.promptAnswers[1:]
			return answer, nil
		},
		Confirm:      func(string) bool { return h.confirm },
		AddRecipient: func(ctx context.Context, name, pub string) error { return h.add(name, pub) },
		NativeStore:  func() (*nativeStore, error) { return h.ns, nil },
		ReplicaNativeStore: func() *nativeStore {
			return h.ns
		},
		Home: func() (string, error) { return h.env.home, nil },
	}
	return h
}

func (h *primaryHarness) add(name, pub string) error {
	h.adds = append(h.adds, replicaHostPair{Name: name, Pubkey: pub})
	if h.onAdd != nil {
		return h.onAdd(name, pub)
	}
	if err := h.ns.addRecipient(name, pub); err != nil {
		return err
	}
	return syncRecipientsConfig(h.ns)
}

func (h *primaryHarness) enable(args ...string) (string, error) {
	var buf bytes.Buffer
	err := enableTailscaleSyncWithRuntime(h.rt, args, &buf)
	return buf.String(), err
}

func (h *primaryHarness) disable(args ...string) (string, error) {
	var buf bytes.Buffer
	err := disableTailscaleSyncWithRuntime(h.rt, args, &buf)
	return buf.String(), err
}

func (h *primaryHarness) status(detailed bool) featureStatus {
	return tailscaleSyncStatusWithRuntime(h.rt, detailed)
}

func testRecipientPub(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("generate age identity: %v", err)
	}
	return id.Recipient().String()
}

func remoteDocJSON(t *testing.T, local string, replica bool, recipients []namedRecipient) []byte {
	t.Helper()
	if recipients == nil {
		recipients = []namedRecipient{}
	}
	raw, err := json.Marshal(remoteRecipientsDoc{Local: local, Replica: replica, Recipients: recipients})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newReplicaRuntime(e *tailscaleTestEnv, ns *nativeStore, tty bool, missing map[string]bool) *tailscaleRuntime {
	return &tailscaleRuntime{
		GOOS: "darwin",
		Run: func(name string, args ...string) ([]byte, []byte, error) {
			return nil, []byte("unexpected command " + name), errors.New("unexpected command")
		},
		LookPath: func(name string) (string, error) {
			if missing[name] {
				return "", errors.New("not found")
			}
			return "/usr/bin/" + name, nil
		},
		IsTTY:              func() bool { return tty },
		Prompt:             func(string) (string, error) { return "", errors.New("unexpected prompt") },
		Confirm:            func(string) bool { return false },
		AddRecipient:       func(context.Context, string, string) error { return errors.New("replica must not add recipients") },
		NativeStore:        func() (*nativeStore, error) { return nil, errors.New("replica must not open primary store") },
		ReplicaNativeStore: func() *nativeStore { return ns },
		Home:               func() (string, error) { return e.home, nil },
	}
}

func TestTailscalePlatformAndInputValidation(t *testing.T) {
	t.Run("primary rejected on macOS", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.rt.GOOS = "darwin"
		h.sshDocs["alpha"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		if _, err := h.enable("--role", "primary", "--hosts", "alpha"); err == nil || !strings.Contains(err.Error(), "Linux only") {
			t.Fatalf("error = %v, want Linux-only rejection", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds = %v, want none", h.adds)
		}
		assertTailscaleFilesAbsent(t, h.env)
		if cfg, err := loadConfig(); err != nil || cfg.TailscaleSync != nil {
			t.Fatalf("config changed on rejected platform: cfg=%+v err=%v", cfg, err)
		}
	})

	t.Run("replica rejected on Windows", func(t *testing.T) {
		e := newTailscaleTestEnv(t)
		ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
		rt := newReplicaRuntime(e, ns, false, nil)
		rt.GOOS = "windows"
		var buf bytes.Buffer
		err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica"}, &buf)
		if err == nil || !strings.Contains(err.Error(), "unsupported on windows") {
			t.Fatalf("error = %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(e.paths.storeDir, nativeIdentityFile)); !os.IsNotExist(statErr) {
			t.Fatalf("identity should not be created: %v", statErr)
		}
		if cfg, err := loadConfig(); err != nil || cfg.TailscaleSync != nil {
			t.Fatalf("config changed: cfg=%+v err=%v", cfg, err)
		}
	})

	t.Run("replica rejects hosts", func(t *testing.T) {
		e := newTailscaleTestEnv(t)
		ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
		rt := newReplicaRuntime(e, ns, false, nil)
		var buf bytes.Buffer
		err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica", "--hosts", "alpha"}, &buf)
		if err == nil || !strings.Contains(err.Error(), "does not accept --hosts") {
			t.Fatalf("error = %v", err)
		}
		if cfg, err := loadConfig(); err != nil || cfg.TailscaleSync != nil {
			t.Fatalf("config changed: cfg=%+v err=%v", cfg, err)
		}
	})

	t.Run("role required without terminal", func(t *testing.T) {
		h := newPrimaryHarness(t)
		if _, err := h.enable(); err == nil || !strings.Contains(err.Error(), "--role is required") {
			t.Fatalf("error = %v", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds = %v, want none", h.adds)
		}
	})

	t.Run("role prompt accepts primary", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.tty = true
		h.promptAnswers = []string{"primary"}
		h.sshDocs["alpha"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		if _, err := h.enable("--hosts", "alpha"); err != nil {
			t.Fatalf("enable with prompted role: %v", err)
		}
		if len(h.adds) != 1 || h.adds[0].Name != "alpha" {
			t.Fatalf("adds = %+v, want alpha", h.adds)
		}
	})

	t.Run("role prompt rejects --yes without role even on TTY", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.tty = true
		h.promptAnswers = []string{"primary"}
		h.sshDocs["alpha"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		if _, err := h.enable("--hosts", "alpha", "--yes"); err == nil || !strings.Contains(err.Error(), "--role is required with --yes") {
			t.Fatalf("error = %v, want --role with --yes rejection", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds = %+v, want none", h.adds)
		}
		assertTailscaleFilesAbsent(t, h.env)
	})

	t.Run("role prompt rejects invalid value", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.tty = true
		h.promptAnswers = []string{"bogus"}
		if _, err := h.enable(); err == nil || !strings.Contains(err.Error(), "invalid role") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("primary needs hosts", func(t *testing.T) {
		h := newPrimaryHarness(t)
		if _, err := h.enable("--role", "primary", "--yes"); err == nil || !strings.Contains(err.Error(), "needs at least one replica host") {
			t.Fatalf("error = %v", err)
		}
		assertTailscaleFilesAbsent(t, h.env)
	})

	t.Run("primary refuses configured replica", func(t *testing.T) {
		h := newPrimaryHarness(t)
		if err := saveConfig(omasealConfig{Backend: "native", Replica: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.enable("--role", "primary", "--hosts", "alpha", "--yes"); err == nil || !strings.Contains(err.Error(), "replica mode is configured") {
			t.Fatalf("error = %v", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds = %v, want none", h.adds)
		}
		assertTailscaleFilesAbsent(t, h.env)
	})

	t.Run("primary refuses replica native store", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.ns.replica = true
		if _, err := h.enable("--role", "primary", "--hosts", "alpha", "--yes"); err == nil || !strings.Contains(err.Error(), "writable native store") {
			t.Fatalf("error = %v", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds = %v, want none", h.adds)
		}
		assertTailscaleFilesAbsent(t, h.env)
	})

	t.Run("primary requires tools", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.missing["scp"] = true
		if _, err := h.enable("--role", "primary", "--hosts", "alpha", "--yes"); err == nil || !strings.Contains(err.Error(), "requires scp on PATH") {
			t.Fatalf("error = %v", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds = %v, want none", h.adds)
		}
		assertTailscaleFilesAbsent(t, h.env)
	})

	t.Run("disable rejects unknown flags", func(t *testing.T) {
		h := newPrimaryHarness(t)
		if _, err := h.disable("--bogus"); err == nil || !strings.Contains(err.Error(), "unknown flag") {
			t.Fatalf("error = %v", err)
		}
		if len(h.calls) != 0 {
			t.Fatalf("calls = %v, want none", h.calls)
		}
	})
}

func TestTailscaleFlagAndHostParsing(t *testing.T) {
	for raw, want := range map[string]string{
		"primary":   "primary",
		" PRIMARY ": "primary",
		"replica":   "replica",
		"Replica":   "replica",
	} {
		got, err := parseTailscaleRole(raw)
		if err != nil || got != want {
			t.Errorf("parseTailscaleRole(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "writer", "primary replica"} {
		if _, err := parseTailscaleRole(raw); err == nil {
			t.Errorf("parseTailscaleRole(%q) should fail", raw)
		}
	}

	hosts, err := parseHostList([]string{"alpha, beta", "alpha", "gamma@tailnet", "delta.east"})
	if err != nil {
		t.Fatalf("parseHostList: %v", err)
	}
	if got := strings.Join(hosts, ","); got != "alpha,beta,gamma@tailnet,delta.east" {
		t.Fatalf("hosts = %q", got)
	}
	empty, err := parseHostList(nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty hosts = %v err=%v", empty, err)
	}
	for _, bad := range []string{"-leading", "bad$host", "host/name", strings.Repeat("a", 254)} {
		if _, err := parseHostList([]string{bad}); err == nil {
			t.Errorf("parseHostList(%q) should fail", bad)
		}
	}

	opt, err := parseTailscaleEnableFlags([]string{"--role", "primary", "--hosts", "a,b", "--hosts=c", "--yes"})
	if err != nil || opt.role != "primary" || strings.Join(opt.hostValues, "|") != "a,b|c" || !opt.yes || opt.replaceStore {
		t.Fatalf("parse flags = %+v err:%v", opt, err)
	}
	opt, err = parseTailscaleEnableFlags([]string{"--role=replica", "-y"})
	if err != nil || opt.role != "replica" || !opt.yes {
		t.Fatalf("parse equals flags = %+v err:%v", opt, err)
	}
	for _, args := range [][]string{
		{"--role"},
		{"--role", "primary", "--role", "replica"},
		{"--role=primary", "--role=replica"},
		{"--hosts"},
		{"--role", "bogus"},
		{"--bogus"},
	} {
		if _, err := parseTailscaleEnableFlags(args); err == nil {
			t.Errorf("parseTailscaleEnableFlags(%v) should fail", args)
		}
	}

	if got := hostRecipientName("user@replica-b"); got != "replica-b" {
		t.Fatalf("hostRecipientName = %q", got)
	}
	if got := hostRecipientName("replica-b"); got != "replica-b" {
		t.Fatalf("hostRecipientName = %q", got)
	}
	if got := hostRecipientName("a@b@c"); got != "c" {
		t.Fatalf("hostRecipientName = %q", got)
	}
}

func TestTailscaleOnlinePeers(t *testing.T) {
	raw := []byte(`{"Peer":{
		"1":{"HostName":"beta","Online":true},
		"2":{"HostName":"alpha","Online":true},
		"3":{"HostName":"offline","Online":false},
		"4":{"HostName":"","DNSName":"gamma.tail.ts.net.","Online":true},
		"5":{"HostName":"alpha","Online":true},
		"6":{"HostName":"bad host","Online":true}
	}}`)
	peers, err := onlineTailscalePeers(raw)
	if err != nil {
		t.Fatalf("onlineTailscalePeers: %v", err)
	}
	if len(peers) != 3 || peers[0].Host != "alpha" || peers[1].Host != "beta" || peers[2].Host != "gamma" {
		t.Fatalf("peers = %+v", peers)
	}
	if _, err := onlineTailscalePeers([]byte("not json")); err == nil {
		t.Fatal("invalid status JSON should fail")
	}
	if got := tailscalePeerHost(tailscalePeer{DNSName: "host.tail.ts.net."}); got != "host" {
		t.Fatalf("DNS fallback = %q", got)
	}
	if got := tailscalePeerHost(tailscalePeer{DNSName: "plain"}); got != "plain" {
		t.Fatalf("DNS no-dot fallback = %q", got)
	}
	if got := tailscalePeerHost(tailscalePeer{}); got != "" {
		t.Fatalf("empty peer host = %q", got)
	}
}

const tailscaleStatusFixture = `{"Peer":{
	"1":{"HostName":"beta","Online":true},
	"2":{"HostName":"alpha","Online":true},
	"3":{"HostName":"offline","Online":false},
	"4":{"HostName":"","DNSName":"gamma.tail.ts.net.","Online":true},
	"5":{"HostName":"alpha","Online":true}
}}`

func TestTailscaleChoosePrimaryHosts(t *testing.T) {
	t.Run("numbered and named peer selection", func(t *testing.T) {
		var progress bytes.Buffer
		prompts := 0
		confirmQuestion := ""
		rt := &tailscaleRuntime{
			LookPath: func(name string) (string, error) {
				if name == "tailscale" {
					return "/usr/bin/tailscale", nil
				}
				return "", errors.New("not found")
			},
			Run: func(name string, args ...string) ([]byte, []byte, error) {
				if name == "tailscale" && len(args) == 2 && args[0] == "status" && args[1] == "--json" {
					return []byte(tailscaleStatusFixture), nil, nil
				}
				return nil, []byte("unexpected " + name), errors.New("unexpected")
			},
			Prompt: func(string) (string, error) {
				prompts++
				return "3, ALPHA, alpha", nil
			},
			Confirm: func(q string) bool {
				confirmQuestion = q
				return true
			},
		}
		hosts, err := choosePrimaryHosts(rt, &progress)
		if err != nil {
			t.Fatalf("choosePrimaryHosts: %v", err)
		}
		if strings.Join(hosts, ",") != "gamma,alpha" {
			t.Fatalf("hosts = %v, want [gamma alpha]", hosts)
		}
		if prompts != 1 {
			t.Fatalf("prompts = %d, want 1", prompts)
		}
		if confirmQuestion != "Configure primary sync for gamma, alpha?" {
			t.Fatalf("confirm question = %q", confirmQuestion)
		}
		out := progress.String()
		for _, want := range []string{"Online Tailscale peers:", "1) alpha", "2) beta", "3) gamma"} {
			if !strings.Contains(out, want) {
				t.Errorf("progress missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("selection out of range", func(t *testing.T) {
		rt := &tailscaleRuntime{
			LookPath: func(string) (string, error) { return "/usr/bin/tailscale", nil },
			Run: func(string, ...string) ([]byte, []byte, error) {
				return []byte(tailscaleStatusFixture), nil, nil
			},
			Prompt:  func(string) (string, error) { return "9", nil },
			Confirm: func(string) bool { return true },
		}
		var progress bytes.Buffer
		if _, err := choosePrimaryHosts(rt, &progress); err == nil || !strings.Contains(err.Error(), "not a listed peer") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("confirmation cancels", func(t *testing.T) {
		rt := &tailscaleRuntime{
			LookPath: func(string) (string, error) { return "/usr/bin/tailscale", nil },
			Run: func(string, ...string) ([]byte, []byte, error) {
				return []byte(tailscaleStatusFixture), nil, nil
			},
			Prompt:  func(string) (string, error) { return "1", nil },
			Confirm: func(string) bool { return false },
		}
		var progress bytes.Buffer
		if _, err := choosePrimaryHosts(rt, &progress); err == nil || !strings.Contains(err.Error(), "cancelled; no changes made") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("manual fallback when tailscale unavailable", func(t *testing.T) {
		var progress bytes.Buffer
		confirmQ := ""
		rt := &tailscaleRuntime{
			LookPath: func(string) (string, error) { return "", errors.New("not found") },
			Run: func(string, ...string) ([]byte, []byte, error) {
				t.Fatal("Run should not be called")
				return nil, nil, nil
			},
			Prompt: func(string) (string, error) { return "alpha, beta", nil },
			Confirm: func(q string) bool {
				confirmQ = q
				return true
			},
		}
		hosts, err := choosePrimaryHosts(rt, &progress)
		if err != nil {
			t.Fatalf("choosePrimaryHosts fallback: %v", err)
		}
		if strings.Join(hosts, ",") != "alpha,beta" {
			t.Fatalf("hosts = %v", hosts)
		}
		if confirmQ != "Configure primary sync for alpha, beta?" {
			t.Fatalf("confirm question = %q", confirmQ)
		}
	})

	t.Run("manual fallback cancellation and invalid host", func(t *testing.T) {
		cancelRT := &tailscaleRuntime{
			LookPath: func(string) (string, error) { return "", errors.New("not found") },
			Prompt:   func(string) (string, error) { return "alpha", nil },
			Confirm:  func(string) bool { return false },
		}
		var progress bytes.Buffer
		if _, err := choosePrimaryHosts(cancelRT, &progress); err == nil || !strings.Contains(err.Error(), "cancelled") {
			t.Fatalf("cancel error = %v", err)
		}
		invalidRT := &tailscaleRuntime{
			LookPath: func(string) (string, error) { return "", errors.New("not found") },
			Prompt:   func(string) (string, error) { return "bad$host", nil },
			Confirm:  func(string) bool { return true },
		}
		if _, err := choosePrimaryHosts(invalidRT, &progress); err == nil || !strings.Contains(err.Error(), "invalid replica host") {
			t.Fatalf("invalid host error = %v", err)
		}
	})
}

func TestTailscalePreflightReplicaHosts(t *testing.T) {
	t.Run("valid hosts and exact ssh command", func(t *testing.T) {
		h := newPrimaryHarness(t)
		pub1, pub2 := testRecipientPub(t), testRecipientPub(t)
		h.sshDocs["host1"] = remoteDocJSON(t, pub1, true, nil)
		h.sshDocs["user@host2"] = remoteDocJSON(t, pub2, true, nil)
		pairs, err := preflightReplicaHosts(h.rt, []string{"host1", "user@host2"}, h.pub)
		if err != nil {
			t.Fatalf("preflight: %v", err)
		}
		if len(pairs) != 2 {
			t.Fatalf("pairs = %+v", pairs)
		}
		if pairs[0] != (replicaHostPair{Host: "host1", Name: "host1", Pubkey: pub1}) {
			t.Fatalf("pair 0 = %+v", pairs[0])
		}
		if pairs[1] != (replicaHostPair{Host: "user@host2", Name: "host2", Pubkey: pub2}) {
			t.Fatalf("pair 1 = %+v", pairs[1])
		}
		wantCall := "ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o ConnectTimeout=10 host1 omaseal recipients list --json"
		if len(h.calls) == 0 || h.calls[0] != wantCall {
			t.Fatalf("ssh call = %v, want first %q", h.calls, wantCall)
		}
	})

	errorCases := []struct {
		name  string
		hosts []string
		docs  func(h *primaryHarness)
		want  string
	}{
		{
			name:  "ssh failure",
			hosts: []string{"host1"},
			docs:  func(h *primaryHarness) {},
			want:  "preflight host1: ssh failed",
		},
		{
			name:  "invalid json",
			hosts: []string{"host1"},
			docs: func(h *primaryHarness) {
				h.sshDocs["host1"] = []byte("not-json")
			},
			want: "invalid omaseal recipients JSON",
		},
		{
			name:  "not replica",
			hosts: []string{"host1"},
			docs: func(h *primaryHarness) {
				h.sshDocs["host1"] = remoteDocJSON(t, testRecipientPub(t), false, nil)
			},
			want: "not a read-only replica",
		},
		{
			name:  "invalid key",
			hosts: []string{"host1"},
			docs: func(h *primaryHarness) {
				h.sshDocs["host1"] = remoteDocJSON(t, "age1notavalidkey", true, nil)
			},
			want: "invalid replica public key",
		},
		{
			name:  "same as primary key",
			hosts: []string{"host1"},
			docs: func(h *primaryHarness) {
				h.sshDocs["host1"] = remoteDocJSON(t, h.pub, true, nil)
			},
			want: "primary's own public key",
		},
		{
			name:  "duplicate recipient names",
			hosts: []string{"host1", "user@host1"},
			docs: func(h *primaryHarness) {
				h.sshDocs["host1"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
				h.sshDocs["user@host1"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
			},
			want: "share recipient name host1",
		},
		{
			name:  "duplicate keys across hosts",
			hosts: []string{"host1", "host2"},
			docs: func(h *primaryHarness) {
				pub := testRecipientPub(t)
				h.sshDocs["host1"] = remoteDocJSON(t, pub, true, nil)
				h.sshDocs["host2"] = remoteDocJSON(t, pub, true, nil)
			},
			want: "same public key",
		},
		{
			name:  "hostname too long for recipient name",
			hosts: []string{strings.Repeat("a", 65)},
			docs: func(h *primaryHarness) {
				h.sshDocs[strings.Repeat("a", 65)] = remoteDocJSON(t, testRecipientPub(t), true, nil)
			},
			want: "cannot be a recipient name",
		},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newPrimaryHarness(t)
			tc.docs(h)
			if _, err := preflightReplicaHosts(h.rt, tc.hosts, h.pub); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestTailscalePlanRecipientAdds(t *testing.T) {
	pub1, pub2, pub3 := testRecipientPub(t), testRecipientPub(t), testRecipientPub(t)
	pairs := []replicaHostPair{
		{Host: "bob", Name: "bob", Pubkey: pub1},
		{Host: "carol", Name: "carol", Pubkey: pub2},
		{Host: "dave", Name: "dave", Pubkey: pub3},
	}

	toAdd, err := planRecipientAdds(pairs,
		[]namedRecipient{{Name: "bob", Pubkey: pub1}},
		[]namedRecipient{{Name: "carol", Pubkey: pub2}})
	if err != nil {
		t.Fatalf("planRecipientAdds: %v", err)
	}
	if len(toAdd) != 2 || toAdd[0].Name != "carol" || toAdd[1].Name != "dave" {
		t.Fatalf("toAdd = %+v", toAdd)
	}

	errorCases := []struct {
		name      string
		pairs     []replicaHostPair
		committed []namedRecipient
		cfg       []namedRecipient
		want      string
	}{
		{
			name:      "name conflict in committed",
			pairs:     []replicaHostPair{{Host: "bob", Name: "bob", Pubkey: pub2}},
			committed: []namedRecipient{{Name: "bob", Pubkey: pub1}},
			want:      `recipient name "bob" is already registered with a different public key`,
		},
		{
			name:  "name conflict in config",
			pairs: []replicaHostPair{{Host: "bob", Name: "bob", Pubkey: pub2}},
			cfg:   []namedRecipient{{Name: "bob", Pubkey: pub1}},
			want:  `recipient name "bob" is already registered with a different public key`,
		},
		{
			name:      "key conflict under other name",
			pairs:     []replicaHostPair{{Host: "carol", Name: "carol", Pubkey: pub1}},
			committed: []namedRecipient{{Name: "alice", Pubkey: pub1}},
			want:      `already registered under recipient name "alice"`,
		},
		{
			name:      "existing lists disagree on name",
			pairs:     pairs[:1],
			committed: []namedRecipient{{Name: "bob", Pubkey: pub1}},
			cfg:       []namedRecipient{{Name: "bob", Pubkey: pub2}},
			want:      `existing recipient "bob" has conflicting public keys`,
		},
		{
			name:      "existing key shared by two names",
			committed: []namedRecipient{{Name: "alice", Pubkey: pub1}},
			cfg:       []namedRecipient{{Name: "bob", Pubkey: pub1}},
			want:      `is used by both "alice" and "bob"`,
		},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := planRecipientAdds(tc.pairs, tc.committed, tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func assertTailscaleFilesAbsent(t *testing.T, e *tailscaleTestEnv) {
	t.Helper()
	for _, p := range []string{e.paths.script, e.paths.serviceUnit, e.paths.pathUnit, e.paths.timerUnit} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should not exist, stat err=%v", p, err)
		}
	}
	if _, err := os.Stat(featureStatePath("tailscale-sync")); !os.IsNotExist(err) {
		t.Errorf("feature state should not exist, stat err=%v", err)
	}
}

func assertFileContentMode(t *testing.T, path string, want []byte, wantMode os.FileMode) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s content mismatch:\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != wantMode {
			t.Fatalf("%s mode = %o, want %o", path, info.Mode().Perm(), wantMode)
		}
	}
}

func TestTailscalePrimaryEnableStatusDisable(t *testing.T) {
	h := newPrimaryHarness(t)
	replicaPub := testRecipientPub(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, replicaPub, true, nil)

	progress, err := h.enable("--role=primary", "--hosts=replica-b", "--yes")
	if err != nil {
		t.Fatalf("enable primary: %v\n%s", err, progress)
	}
	for _, want := range []string{
		"preflight ok: replica-b (replica-b, read-only replica)",
		"registered recipient replica-b for replica-b",
		"installed sync script at " + h.env.paths.script,
		"installed and enabled systemd user units in " + h.env.paths.systemdDir,
		"primary sync configured for replica-b",
	} {
		if !strings.Contains(progress, want) {
			t.Errorf("progress missing %q:\n%s", want, progress)
		}
	}
	if len(h.adds) != 1 || h.adds[0].Name != "replica-b" || h.adds[0].Pubkey != replicaPub {
		t.Fatalf("adds = %+v", h.adds)
	}
	wantSSH := "ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o ConnectTimeout=10 replica-b omaseal recipients list --json"
	if len(h.calls) == 0 || h.calls[0] != wantSSH {
		t.Fatalf("first call = %v, want %q", h.calls, wantSSH)
	}
	committed := h.ns.committedRecipients()
	if len(committed) != 1 || committed[0].Name != "replica-b" || committed[0].Pubkey != replicaPub {
		t.Fatalf("committed recipients = %+v", committed)
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Replica || cfg.TailscaleSync == nil || cfg.TailscaleSync.Role != "primary" ||
		len(cfg.TailscaleSync.Hosts) != 1 || cfg.TailscaleSync.Hosts[0] != "replica-b" {
		t.Fatalf("config = %+v tailscale=%+v", cfg, cfg.TailscaleSync)
	}
	if len(cfg.Recipients) != 1 || cfg.Recipients[0].Name != "replica-b" || cfg.Recipients[0].Pubkey != replicaPub {
		t.Fatalf("config recipients were lost on feature save: %+v", cfg.Recipients)
	}

	paths := h.env.paths
	expected := map[string]struct {
		data []byte
		mode os.FileMode
	}{
		paths.script:      {tailscaleSyncScript, 0o755},
		paths.serviceUnit: {tailscaleServiceUnit([]string{"replica-b"}, paths), 0o644},
		paths.pathUnit:    {tailscalePathUnit(paths), 0o644},
		paths.timerUnit:   {tailscaleTimerUnit(), 0o644},
	}
	for p, want := range expected {
		assertFileContentMode(t, p, want.data, want.mode)
	}
	st, err := loadFeatureState("tailscale-sync")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Files) != len(expected) {
		t.Fatalf("managed file count = %d, want %d: %+v", len(st.Files), len(expected), st.Files)
	}
	for p, want := range expected {
		if st.Files[p] != bytesSHA256(want.data) {
			t.Errorf("state hash for %s = %q, want %q", st.Files[p], st.Files[p], bytesSHA256(want.data))
		}
	}

	wantSystemctl := []string{
		"systemctl --user daemon-reload",
		"systemctl --user enable --now omaseal-sync.path",
		"systemctl --user enable --now omaseal-sync.timer",
		"systemctl --user restart omaseal-sync.service",
	}
	var systemctlCalls []string
	for _, c := range h.calls {
		if strings.HasPrefix(c, "systemctl ") {
			systemctlCalls = append(systemctlCalls, c)
		}
	}
	if strings.Join(systemctlCalls, "|") != strings.Join(wantSystemctl, "|") {
		t.Fatalf("systemctl calls = %v, want %v", systemctlCalls, wantSystemctl)
	}

	status := h.status(true)
	if !status.Enabled || status.State != "enabled" || status.Summary != "primary for 1 host(s): replica-b" {
		t.Fatalf("detailed status = %+v", status)
	}
	checks := checkMap(status)
	for _, name := range []string{
		"role", "replica-flag", "hosts", "sync-script", "service-unit", "path-unit",
		"timer-unit", "service-health", "tailscale", "ssh", "scp", "python3", "systemctl",
	} {
		c, ok := checks[name]
		if !ok {
			t.Errorf("status missing check %q", name)
			continue
		}
		if !c.OK {
			t.Errorf("check %s failed: %+v", name, c)
		}
	}
	if checks["role"].Detail != "primary" || checks["hosts"].Detail != "replica-b" {
		t.Fatalf("role/hosts detail = %+v / %+v", checks["role"], checks["hosts"])
	}
	if !strings.Contains(checks["service-health"].Detail, "omaseal-sync.path active") ||
		!strings.Contains(checks["service-health"].Detail, "omaseal-sync.timer active") {
		t.Fatalf("service-health detail = %q", checks["service-health"].Detail)
	}

	callsBeforeFast := len(h.calls)
	fast := h.status(false)
	if fast.State != "enabled" || len(fast.Checks) != 0 {
		t.Fatalf("fast status = %+v", fast)
	}
	if len(h.calls) != callsBeforeFast {
		t.Fatalf("fast status probed commands: %v", h.calls[callsBeforeFast:])
	}

	progress, err = h.enable("--role=primary", "--hosts=replica-b", "--yes")
	if err != nil {
		t.Fatalf("idempotent re-enable: %v\n%s", err, progress)
	}
	if len(h.adds) != 1 {
		t.Fatalf("re-enable added duplicate recipients: %+v", h.adds)
	}
	if !strings.Contains(progress, "replica-b already registered as replica-b") {
		t.Fatalf("re-enable progress did not report existing recipient:\n%s", progress)
	}
	if st2, err := loadFeatureState("tailscale-sync"); err != nil || len(st2.Files) != len(expected) {
		t.Fatalf("state after re-enable = %+v err=%v", st2, err)
	}
	if cfg, err := loadConfig(); err != nil || len(cfg.Recipients) != 1 || cfg.TailscaleSync == nil || cfg.TailscaleSync.Role != "primary" {
		t.Fatalf("config after re-enable = %+v err=%v", cfg, err)
	}

	filesPresentAtStop := false
	serviceStoppedWithFilesPresent := false
	h.onRun = func(name string, args ...string) {
		if name == "systemctl" && len(args) >= 3 && args[1] == "disable" {
			if _, err := os.Stat(paths.pathUnit); err == nil {
				filesPresentAtStop = true
			}
		}
		if name == "systemctl" && len(args) >= 3 && args[1] == "stop" {
			_, pathErr := os.Stat(paths.pathUnit)
			_, timerErr := os.Stat(paths.timerUnit)
			_, serviceErr := os.Stat(paths.serviceUnit)
			serviceStoppedWithFilesPresent = pathErr == nil && timerErr == nil && serviceErr == nil
		}
	}
	callsBeforeDisable := len(h.calls)
	progress, err = h.disable("--yes")
	if err != nil {
		t.Fatalf("disable primary: %v\n%s", err, progress)
	}
	if !filesPresentAtStop {
		t.Fatal("systemd units were stopped only after files were removed")
	}
	if !serviceStoppedWithFilesPresent {
		t.Fatal("worker service was stopped after files were removed")
	}
	disableCalls := h.calls[callsBeforeDisable:]
	wantDisable := []string{
		"systemctl --user disable --now omaseal-sync.path omaseal-sync.timer",
		"systemctl --user stop omaseal-sync.service",
	}
	if !reflect.DeepEqual(disableCalls, wantDisable) {
		t.Fatalf("disable calls = %v, want %v", disableCalls, wantDisable)
	}
	for _, want := range []string{
		"stopped omaseal-sync.path and omaseal-sync.timer",
		"stopped omaseal-sync.service",
		"removed managed sync script and systemd user units",
		"retained recipients (not removed): replica-b",
		"remove with: omaseal recipients rm replica-b",
		"tailscale-sync disabled; prior replica flag restored",
	} {
		if !strings.Contains(progress, want) {
			t.Errorf("disable progress missing %q:\n%s", want, progress)
		}
	}
	for p := range expected {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should be removed, stat err=%v", p, err)
		}
	}
	if _, err := os.Stat(featureStatePath("tailscale-sync")); !os.IsNotExist(err) {
		t.Fatalf("state should be removed: %v", err)
	}
	cfg, err = loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TailscaleSync != nil || cfg.Replica {
		t.Fatalf("config not cleared/restored: %+v", cfg)
	}
	if len(cfg.Recipients) != 1 || cfg.Recipients[0].Name != "replica-b" {
		t.Fatalf("disable removed recipients from config: %+v", cfg.Recipients)
	}
	if committed := h.ns.committedRecipients(); len(committed) != 1 || committed[0].Name != "replica-b" {
		t.Fatalf("disable touched committed recipients: %+v", committed)
	}

	callsBeforeNoop := len(h.calls)
	progress, err = h.disable()
	if err != nil || !strings.Contains(progress, "tailscale-sync is not enabled") {
		t.Fatalf("second disable: err=%v progress=%s", err, progress)
	}
	if len(h.calls) != callsBeforeNoop {
		t.Fatalf("no-op disable ran commands: %v", h.calls[callsBeforeNoop:])
	}
}

func TestTailscalePrimaryStatusDegraded(t *testing.T) {
	h := newPrimaryHarness(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if err := os.WriteFile(h.env.paths.script, append(append([]byte{}, tailscaleSyncScript...), []byte("\n# local edit\n")...), 0o755); err != nil {
		t.Fatal(err)
	}
	h.serviceStatus = "inactive"
	h.missing["scp"] = true
	h.missing["tailscale"] = true

	status := h.status(true)
	if status.State != "degraded" {
		t.Fatalf("status = %+v", status)
	}
	checks := checkMap(status)
	if checks["sync-script"].OK || !strings.Contains(checks["sync-script"].Detail, "modified after install") {
		t.Fatalf("sync-script check = %+v", checks["sync-script"])
	}
	if checks["service-health"].OK || !strings.Contains(checks["service-health"].Detail, "omaseal-sync.path inactive") ||
		!strings.Contains(checks["service-health"].Detail, "omaseal-sync.timer inactive") {
		t.Fatalf("service-health check = %+v", checks["service-health"])
	}
	if checks["scp"].OK {
		t.Fatalf("scp check should fail: %+v", checks["scp"])
	}
	if checks["tailscale"].OK {
		t.Fatalf("tailscale check should report missing: %+v", checks["tailscale"])
	}
	for _, want := range []string{"sync files need attention", "sync service is not active", "scp unavailable"} {
		if !strings.Contains(status.Summary, want) {
			t.Errorf("summary missing %q: %q", want, status.Summary)
		}
	}
	if strings.Contains(status.Summary, "tailscale unavailable") {
		t.Errorf("optional tailscale tool should not degrade primary: %q", status.Summary)
	}

	callsBeforeFast := len(h.calls)
	fast := h.status(false)
	if fast.State != "degraded" || len(fast.Checks) != 0 || !strings.Contains(fast.Summary, "sync files need attention") {
		t.Fatalf("fast degraded status = %+v", fast)
	}
	if len(h.calls) != callsBeforeFast {
		t.Fatalf("fast status probed commands: %v", h.calls[callsBeforeFast:])
	}
}

func TestTailscalePrimaryDisableSafety(t *testing.T) {
	t.Run("modified managed file left in place", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
			t.Fatalf("enable: %v", err)
		}
		edited := append(append([]byte{}, tailscaleSyncScript...), []byte("\n# user edit\n")...)
		if err := os.WriteFile(h.env.paths.script, edited, 0o755); err != nil {
			t.Fatal(err)
		}
		progress, err := h.disable("--yes")
		if err != nil {
			t.Fatalf("disable: %v\n%s", err, progress)
		}
		if !strings.Contains(progress, "left "+h.env.paths.script+" in place (modified after install)") {
			t.Fatalf("disable did not report modified file:\n%s", progress)
		}
		if got, err := os.ReadFile(h.env.paths.script); err != nil || !bytes.Equal(got, edited) {
			t.Fatalf("modified script changed/removed: err=%v", err)
		}
		for _, p := range []string{h.env.paths.serviceUnit, h.env.paths.pathUnit, h.env.paths.timerUnit} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Errorf("unmodified managed file %s should be removed: %v", p, err)
			}
		}
		if _, err := os.Stat(featureStatePath("tailscale-sync")); !os.IsNotExist(err) {
			t.Fatalf("state should be removed: %v", err)
		}
		if cfg, err := loadConfig(); err != nil || cfg.TailscaleSync != nil {
			t.Fatalf("config not cleared: cfg=%+v err=%v", cfg, err)
		}
	})

	t.Run("systemctl failure stops before removing files", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
			t.Fatalf("enable: %v", err)
		}
		h.systemctlErr = errors.New("dbus unavailable")
		progress, err := h.disable("--yes")
		if err == nil || !strings.Contains(err.Error(), "stop omaseal-sync units") || !strings.Contains(err.Error(), "no files were removed") {
			t.Fatalf("disable error = %v\n%s", err, progress)
		}
		for _, p := range []string{h.env.paths.script, h.env.paths.serviceUnit, h.env.paths.pathUnit, h.env.paths.timerUnit} {
			if _, statErr := os.Stat(p); statErr != nil {
				t.Errorf("managed file %s removed despite systemctl failure: %v", p, statErr)
			}
		}
		if _, err := os.Stat(featureStatePath("tailscale-sync")); err != nil {
			t.Fatalf("state removed despite systemctl failure: %v", err)
		}
		cfg, err := loadConfig()
		if err != nil || cfg.TailscaleSync == nil || cfg.TailscaleSync.Role != "primary" {
			t.Fatalf("config cleared despite systemctl failure: cfg=%+v err=%v", cfg, err)
		}
	})

	t.Run("modified owned target blocks before preflight and adds", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
			t.Fatalf("enable: %v", err)
		}
		if err := os.WriteFile(h.env.paths.script, []byte("# edited\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		h.adds = nil
		h.calls = nil
		if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err == nil || !strings.Contains(err.Error(), "modified after OmaSeal installed it") {
			t.Fatalf("error = %v", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds happened before managed-target validation: %+v", h.adds)
		}
		if len(h.calls) != 0 {
			t.Fatalf("preflight ran before managed-target validation: %v", h.calls)
		}
	})
}

func TestTailscalePrimaryPreflightBlocksAdds(t *testing.T) {
	t.Run("second host unreachable", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.sshDocs["alpha"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		if _, err := h.enable("--role", "primary", "--hosts", "alpha,beta", "--yes"); err == nil || !strings.Contains(err.Error(), "preflight beta: ssh failed") {
			t.Fatalf("error = %v", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds registered before all preflights passed: %+v", h.adds)
		}
		if cfg, err := loadConfig(); err != nil || cfg.TailscaleSync != nil {
			t.Fatalf("config written despite preflight failure: cfg=%+v err=%v", cfg, err)
		}
		assertTailscaleFilesAbsent(t, h.env)
		for _, c := range h.calls {
			if strings.HasPrefix(c, "systemctl ") {
				t.Fatalf("systemctl ran despite preflight failure: %v", c)
			}
		}
	})

	t.Run("second host not replica", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.sshDocs["alpha"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		h.sshDocs["beta"] = remoteDocJSON(t, testRecipientPub(t), false, nil)
		if _, err := h.enable("--role", "primary", "--hosts", "alpha,beta", "--yes"); err == nil || !strings.Contains(err.Error(), "not a read-only replica") {
			t.Fatalf("error = %v", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds registered before all preflights passed: %+v", h.adds)
		}
		assertTailscaleFilesAbsent(t, h.env)
	})

	t.Run("second host invalid JSON", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.sshDocs["alpha"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		h.sshDocs["beta"] = []byte("garbage")
		if _, err := h.enable("--role", "primary", "--hosts", "alpha,beta", "--yes"); err == nil || !strings.Contains(err.Error(), "invalid omaseal recipients JSON") {
			t.Fatalf("error = %v", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds = %+v", h.adds)
		}
		assertTailscaleFilesAbsent(t, h.env)
	})

	t.Run("unmanaged existing script blocks before preflight", func(t *testing.T) {
		h := newPrimaryHarness(t)
		if err := os.MkdirAll(filepath.Dir(h.env.paths.script), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.env.paths.script, []byte("#!/bin/sh\n# user script\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		h.sshDocs["alpha"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		if _, err := h.enable("--role", "primary", "--hosts", "alpha", "--yes"); err == nil || !strings.Contains(err.Error(), "already exists and is not managed") {
			t.Fatalf("error = %v", err)
		}
		if len(h.adds) != 0 {
			t.Fatalf("adds happened before local target validation: %+v", h.adds)
		}
		if len(h.calls) != 0 {
			t.Fatalf("preflight ran before local target validation: %v", h.calls)
		}
		if got, _ := os.ReadFile(h.env.paths.script); string(got) != "#!/bin/sh\n# user script\n" {
			t.Fatalf("pre-existing script was changed: %q", got)
		}
		for _, p := range []string{h.env.paths.serviceUnit, h.env.paths.pathUnit, h.env.paths.timerUnit} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Errorf("managed file %s should not exist: %v", p, err)
			}
		}
		if _, err := os.Stat(featureStatePath("tailscale-sync")); !os.IsNotExist(err) {
			t.Errorf("feature state should not exist: %v", err)
		}
	})

	t.Run("partial recipient registration failure reported", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.sshDocs["alpha"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		h.sshDocs["beta"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		h.onAdd = func(name, pub string) error {
			if name == "beta" {
				return errors.New("presence denied")
			}
			return nil
		}
		_, err := h.enable("--role", "primary", "--hosts", "alpha,beta", "--yes")
		if err == nil {
			t.Fatal("expected partial registration failure")
		}
		for _, want := range []string{
			"recipient registration failed",
			"beta (beta): presence denied",
			"registered before failure: alpha",
		} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error missing %q: %v", want, err)
			}
		}
		if len(h.adds) != 2 || h.adds[0].Name != "alpha" || h.adds[1].Name != "beta" {
			t.Fatalf("adds = %+v", h.adds)
		}
		if cfg, err := loadConfig(); err != nil || cfg.TailscaleSync != nil {
			t.Fatalf("config written despite registration failure: cfg=%+v err=%v", cfg, err)
		}
		assertTailscaleFilesAbsent(t, h.env)
		for _, c := range h.calls {
			if strings.HasPrefix(c, "systemctl ") {
				t.Fatalf("systemctl ran despite registration failure: %v", c)
			}
		}
	})
}

func TestTailscaleStatusUnconfiguredAndUnknownRole(t *testing.T) {
	e := newTailscaleTestEnv(t)
	ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
	rt := newReplicaRuntime(e, ns, false, nil)

	fast := tailscaleSyncStatusWithRuntime(rt, false)
	if fast.State != "disabled" || fast.Enabled || reqContains(fast.Summary, "not configured") == false || len(fast.Checks) != 0 {
		t.Fatalf("unconfigured fast status = %+v", fast)
	}
	detailed := tailscaleSyncStatusWithRuntime(rt, true)
	if detailed.State != "disabled" || len(detailed.Checks) < 2 {
		t.Fatalf("unconfigured detailed status = %+v", detailed)
	}
	checks := checkMap(detailed)
	if checks["role"].OK || checks["role"].Detail != "none" || !checks["replica-flag"].OK {
		t.Fatalf("unconfigured checks = %+v", checks)
	}

	if err := saveConfig(omasealConfig{Backend: "native", TailscaleSync: &tailscaleSyncConfig{Role: "bogus"}}); err != nil {
		t.Fatal(err)
	}
	bad := tailscaleSyncStatusWithRuntime(rt, true)
	if bad.State != "degraded" || !strings.Contains(bad.Summary, `unknown role "bogus"`) {
		t.Fatalf("unknown role status = %+v", bad)
	}
}

func reqContains(s, sub string) bool { return strings.Contains(s, sub) }

func TestTailscaleReplicaEnableStatusDisable(t *testing.T) {
	e := newTailscaleTestEnv(t)
	ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
	ns.prompt = func(string) (string, error) { return "replica-pass", nil }
	oldTTY := stdinIsTTY
	stdinIsTTY = func() bool { return true }
	t.Cleanup(func() { stdinIsTTY = oldTTY })
	rt := newReplicaRuntime(e, ns, true, map[string]bool{"tailscale": true})

	var buf bytes.Buffer
	if err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica"}, &buf); err != nil {
		t.Fatalf("enable replica: %v\n%s", err, buf.String())
	}
	progress := buf.String()
	identityPath := filepath.Join(e.paths.storeDir, nativeIdentityFile)
	pubPath := filepath.Join(e.paths.storeDir, nativePubFile)
	if _, err := os.Stat(identityPath); err != nil {
		t.Fatalf("replica identity not created: %v", err)
	}
	pubRaw, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("replica public key missing: %v", err)
	}
	pub := strings.TrimSpace(string(pubRaw))
	if _, err := validateRecipientPubkey(pub); err != nil {
		t.Fatalf("replica public key invalid: %v", err)
	}
	for _, want := range []string{
		"public recipient key: " + pub,
		"add it on the primary: omaseal recipients add <key> --name <this-host>",
		"or run primary setup with this host in --hosts",
	} {
		if !strings.Contains(progress, want) {
			t.Errorf("replica enable progress missing %q:\n%s", want, progress)
		}
	}
	for _, p := range []string{e.paths.script, e.paths.serviceUnit, e.paths.pathUnit, e.paths.timerUnit} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("replica must not install primary file %s: %v", p, err)
		}
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Replica || cfg.TailscaleSync == nil || cfg.TailscaleSync.Role != "replica" || len(cfg.TailscaleSync.Hosts) != 0 {
		t.Fatalf("replica config = %+v", cfg)
	}
	st, err := loadFeatureState("tailscale-sync")
	if err != nil {
		t.Fatal(err)
	}
	if st.ReplicaBefore == nil || *st.ReplicaBefore || len(st.Files) != 0 {
		t.Fatalf("replica state = %+v", st)
	}

	status := tailscaleSyncStatusWithRuntime(rt, true)
	if !status.Enabled || status.State != "enabled" || status.Summary != "replica (read-only); public key "+pub {
		t.Fatalf("replica status = %+v", status)
	}
	checks := checkMap(status)
	if !checks["role"].OK || checks["role"].Detail != "replica" || !checks["identity"].OK || checks["identity"].Detail != pub {
		t.Fatalf("replica role/identity checks = %+v", checks)
	}
	if !checks["replica-flag"].OK {
		t.Fatalf("replica-flag check = %+v", checks["replica-flag"])
	}
	if checks["tailscale"].OK {
		t.Fatalf("missing tailscale should be reported: %+v", checks["tailscale"])
	}
	if !checks["ssh"].OK || !checks["python3"].OK {
		t.Fatalf("ssh/python3 checks = %+v / %+v", checks["ssh"], checks["python3"])
	}

	// A non-TTY re-enable reuses the existing identity and produces the same key.
	ns2 := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
	rt2 := newReplicaRuntime(e, ns2, false, nil)
	buf.Reset()
	if err := enableTailscaleSyncWithRuntime(rt2, []string{"--role=replica"}, &buf); err != nil {
		t.Fatalf("non-TTY replica re-enable: %v\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "public recipient key: "+pub) {
		t.Fatalf("re-enable did not reuse replica public key:\n%s", buf.String())
	}
	st, err = loadFeatureState("tailscale-sync")
	if err != nil || st.ReplicaBefore == nil || *st.ReplicaBefore {
		t.Fatalf("replica state after re-enable = %+v err=%v", st, err)
	}

	buf.Reset()
	if err := disableTailscaleSyncWithRuntime(rt, []string{"--yes"}, &buf); err != nil {
		t.Fatalf("disable replica: %v\n%s", err, buf.String())
	}
	progress = buf.String()
	if !strings.Contains(progress, "tailscale-sync disabled; prior replica flag restored") {
		t.Fatalf("replica disable progress:\n%s", progress)
	}
	cfg, err = loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Replica || cfg.TailscaleSync != nil {
		t.Fatalf("replica disable config = %+v", cfg)
	}
	if _, err := os.Stat(featureStatePath("tailscale-sync")); !os.IsNotExist(err) {
		t.Fatalf("replica state should be removed: %v", err)
	}
	for _, p := range []string{identityPath, pubPath} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("disable removed identity file %s: %v", p, err)
		}
	}

	buf.Reset()
	if err := disableTailscaleSyncWithRuntime(rt, nil, &buf); err != nil || !strings.Contains(buf.String(), "not enabled") {
		t.Fatalf("second replica disable: err=%v progress=%s", err, buf.String())
	}
}

func TestTailscaleReplicaRestoresPriorReplicaFlag(t *testing.T) {
	e := newTailscaleTestEnv(t)
	if err := saveConfig(omasealConfig{Backend: "native", Replica: true}); err != nil {
		t.Fatal(err)
	}
	ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
	ns.prompt = func(string) (string, error) { return "replica-pass", nil }
	oldTTY := stdinIsTTY
	stdinIsTTY = func() bool { return true }
	t.Cleanup(func() { stdinIsTTY = oldTTY })
	rt := newReplicaRuntime(e, ns, true, nil)
	var buf bytes.Buffer
	if err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica"}, &buf); err != nil {
		t.Fatalf("enable replica: %v\n%s", err, buf.String())
	}
	st, err := loadFeatureState("tailscale-sync")
	if err != nil {
		t.Fatal(err)
	}
	if st.ReplicaBefore == nil || !*st.ReplicaBefore {
		t.Fatalf("state did not record prior replica flag true: %+v", st)
	}
	buf.Reset()
	if err := disableTailscaleSyncWithRuntime(rt, nil, &buf); err != nil {
		t.Fatalf("disable replica: %v\n%s", err, buf.String())
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Replica || cfg.TailscaleSync != nil {
		t.Fatalf("disable did not restore replica true: %+v", cfg)
	}
}

func TestTailscaleReplicaSafety(t *testing.T) {
	t.Run("non-TTY missing identity fails before config", func(t *testing.T) {
		e := newTailscaleTestEnv(t)
		ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
		rt := newReplicaRuntime(e, ns, false, nil)
		var buf bytes.Buffer
		err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica"}, &buf)
		if err == nil || !strings.Contains(err.Error(), "identity not initialized") {
			t.Fatalf("error = %v", err)
		}
		for _, p := range []string{
			filepath.Join(e.paths.storeDir, nativeIdentityFile),
			filepath.Join(e.paths.storeDir, nativePubFile),
		} {
			if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
				t.Errorf("identity file %s created in non-TTY mode: %v", p, statErr)
			}
		}
		if cfg, err := loadConfig(); err != nil || cfg.Replica || cfg.TailscaleSync != nil {
			t.Fatalf("config changed on failed replica enable: cfg=%+v err=%v", cfg, err)
		}
		if _, err := os.Stat(featureStatePath("tailscale-sync")); !os.IsNotExist(err) {
			t.Fatalf("state created on failed replica enable: %v", err)
		}
	})

	t.Run("state save failure rolls back config", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("permission-based failure injection requires a non-root Unix user")
		}
		e := newTailscaleTestEnv(t)
		featuresDir := filepath.Dir(featureStatePath("tailscale-sync"))
		if err := os.MkdirAll(featuresDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// The operation lock must still open while the state write itself fails.
		if err := os.WriteFile(filepath.Join(featuresDir, "tailscale-sync.lock"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(featuresDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(featuresDir, 0o700) })
		ns := newNativeStoreAt(e.paths.storeDir, e.runtimeDir)
		ns.prompt = func(string) (string, error) { return "replica-pass", nil }
		oldTTY := stdinIsTTY
		stdinIsTTY = func() bool { return true }
		t.Cleanup(func() { stdinIsTTY = oldTTY })
		rt := newReplicaRuntime(e, ns, true, nil)
		var buf bytes.Buffer
		err := enableTailscaleSyncWithRuntime(rt, []string{"--role", "replica"}, &buf)
		if err == nil || !strings.Contains(err.Error(), "save feature state") {
			t.Fatalf("error = %v, want state save failure", err)
		}
		cfg, loadErr := loadConfig()
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		if cfg.Replica || cfg.TailscaleSync != nil {
			t.Fatalf("config rolled back incorrectly: %+v", cfg)
		}
	})
}

func TestTailscaleReplicaRejectsPrimaryRole(t *testing.T) {
	h := newPrimaryHarness(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	if progress, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
		t.Fatalf("enable primary: %v\n%s", err, progress)
	}
	beforeCfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	beforeState, err := loadFeatureState("tailscale-sync")
	if err != nil {
		t.Fatal(err)
	}

	progress, err := h.enable("--role", "replica")
	if err == nil || !strings.Contains(err.Error(), "disable tailscale-sync") {
		t.Fatalf("replica enable error = %v, want disable-first guidance\n%s", err, progress)
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Replica || cfg.TailscaleSync == nil || cfg.TailscaleSync.Role != "primary" {
		t.Fatalf("role changed after rejected replica enable: %+v", cfg)
	}
	if len(cfg.TailscaleSync.Hosts) != len(beforeCfg.TailscaleSync.Hosts) {
		t.Fatalf("hosts changed after rejected replica enable: %+v", cfg.TailscaleSync.Hosts)
	}
	st, err := loadFeatureState("tailscale-sync")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(st, beforeState) {
		t.Fatalf("feature state changed after rejected replica enable: %+v, want %+v", st, beforeState)
	}
	for _, path := range []string{h.env.paths.script, h.env.paths.serviceUnit, h.env.paths.pathUnit, h.env.paths.timerUnit} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("managed primary file %s removed: %v", path, err)
		}
	}
	for _, call := range h.calls {
		if strings.HasPrefix(call, "systemctl --user disable") {
			t.Fatalf("rejected replica enable stopped triggers: %s", call)
		}
	}
}

func TestTailscalePrimaryUsesXDGConfigHome(t *testing.T) {
	h := newPrimaryHarness(t)
	customConfig := filepath.Join(t.TempDir(), "custom-config")
	t.Setenv("XDG_CONFIG_HOME", customConfig)
	h.env.paths = tailscalePathsForHome(h.env.home)
	wantDir := filepath.Join(customConfig, "systemd", "user")
	if h.env.paths.systemdDir != wantDir {
		t.Fatalf("systemd dir = %q, want %q", h.env.paths.systemdDir, wantDir)
	}
	h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	if progress, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
		t.Fatalf("enable primary with XDG_CONFIG_HOME: %v\n%s", err, progress)
	}
	for _, path := range []string{h.env.paths.serviceUnit, h.env.paths.pathUnit, h.env.paths.timerUnit} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("unit not installed under XDG_CONFIG_HOME at %s: %v", path, err)
		}
	}
	status := h.status(true)
	if checks := checkMap(status); !checks["service-unit"].OK || checks["service-unit"].Detail != "installed" {
		t.Fatalf("status did not read units from XDG_CONFIG_HOME: %+v", checks["service-unit"])
	}
}

func TestSyncServiceUnitsGolden(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	paths := tailscalePathsForHome("/home/tester")
	if paths.script != "/home/tester/.local/bin/omaseal-sync" ||
		paths.systemdDir != "/home/tester/.config/systemd/user" ||
		paths.storeDir != "/home/tester/.local/state/omaseal/native" ||
		paths.storePath != "/home/tester/.local/state/omaseal/native/store.json" {
		t.Fatalf("paths = %+v", paths)
	}

	wantService := `[Unit]
Description=OmaSeal native store replica sync
Documentation=https://github.com/duketopceo/OmaSeal
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Environment=OMASEAL_REPLICA_HOSTS=alpha,beta
Environment=OMASEAL_STORE=/home/tester/.local/state/omaseal/native/store.json
ExecStart=/home/tester/.local/bin/omaseal-sync
# Do not hang a user session if Tailscale SSH is down; the timer retries.
TimeoutStartSec=150
`
	if got := string(tailscaleServiceUnit([]string{"alpha", "beta"}, paths)); got != wantService {
		t.Fatalf("service unit mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, wantService)
	}
	wantPath := `[Unit]
Description=Watch OmaSeal native store for replica sync
Documentation=https://github.com/duketopceo/OmaSeal

[Path]
PathChanged=/home/tester/.local/state/omaseal/native
PathModified=/home/tester/.local/state/omaseal/native/store.json
Unit=omaseal-sync.service
MakeDirectory=false

[Install]
WantedBy=default.target
`
	if got := string(tailscalePathUnit(paths)); got != wantPath {
		t.Fatalf("path unit mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, wantPath)
	}
	wantTimer := `[Unit]
Description=Hourly backstop for OmaSeal replica sync
Documentation=https://github.com/duketopceo/OmaSeal

[Timer]
OnCalendar=hourly
Persistent=true
AccuracySec=5min
Unit=omaseal-sync.service

[Install]
WantedBy=timers.target
`
	if got := string(tailscaleTimerUnit()); got != wantTimer {
		t.Fatalf("timer unit mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, wantTimer)
	}

	files := tailscaleManagedFiles([]string{"alpha", "beta"}, paths)
	if len(files) != 4 {
		t.Fatalf("managed files = %d, want 4", len(files))
	}
	wantModes := map[string]os.FileMode{
		paths.script:      0o755,
		paths.serviceUnit: 0o644,
		paths.pathUnit:    0o644,
		paths.timerUnit:   0o644,
	}
	for _, f := range files {
		if wantModes[f.path] != f.mode {
			t.Errorf("mode for %s = %o, want %o", f.path, f.mode, wantModes[f.path])
		}
		if len(f.data) == 0 {
			t.Errorf("empty data for %s", f.path)
		}
	}

	if got := systemdEscape("100%"); got != "100%%" {
		t.Fatalf("systemdEscape = %q", got)
	}
	if got := systemdArg("plain"); got != "plain" {
		t.Fatalf("systemdArg plain = %q", got)
	}
	if got := systemdArg("a b%"); got != `"a b%%"` {
		t.Fatalf("systemdArg quoted = %q", got)
	}
	if got := systemdEnvironment("K", "plain"); got != "Environment=K=plain" {
		t.Fatalf("systemdEnvironment plain = %q", got)
	}
	if got := systemdEnvironment("K", "a b%"); got != `Environment="K=a b%%"` {
		t.Fatalf("systemdEnvironment quoted = %q", got)
	}
	if got := systemdEnvironment("K", "/tmp/100%/store.json"); got != "Environment=K=/tmp/100%%/store.json" {
		t.Fatalf("systemdEnvironment percent = %q", got)
	}
	weird := paths
	weird.script = "/home/a b/100%/run"
	weird.storePath = "/tmp/100%/store.json"
	service := string(tailscaleServiceUnit([]string{"alpha"}, weird))
	if !strings.Contains(service, `Environment=OMASEAL_STORE=/tmp/100%%/store.json`) {
		t.Fatalf("service did not escape store path:\n%s", service)
	}
	if !strings.Contains(service, `ExecStart="/home/a b/100%%/run"`) {
		t.Fatalf("service did not quote/escape exec path:\n%s", service)
	}
}

func TestTailscalePrimaryWorkerFailureStatus(t *testing.T) {
	h := newPrimaryHarness(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
		t.Fatalf("enable: %v", err)
	}
	h.workerStatus = "LoadState=loaded\nActiveState=failed\nResult=exit-code\nExecMainStatus=3\n"
	status := h.status(true)
	if status.State != "degraded" || !strings.Contains(status.Summary, "sync worker service has failed") {
		t.Fatalf("worker failure status = %+v", status)
	}
	if strings.Contains(status.Summary, "sync service is not active") {
		t.Fatalf("active path/timer should not be reported inactive: %q", status.Summary)
	}
	checks := checkMap(status)
	health := checks["service-health"]
	if health.OK {
		t.Fatalf("service-health should fail: %+v", health)
	}
	for _, want := range []string{
		"omaseal-sync.path active",
		"omaseal-sync.timer active",
		"omaseal-sync.service failed (result=exit-code, exit=3)",
	} {
		if !strings.Contains(health.Detail, want) {
			t.Errorf("service-health detail missing %q: %q", want, health.Detail)
		}
	}
	if !checks["sync-script"].OK || !checks["service-unit"].OK || !checks["path-unit"].OK || !checks["timer-unit"].OK {
		t.Fatalf("worker failure should not mark managed files bad: %+v", checks)
	}
}

func TestTailscalePrimaryDisableStopsWorkerBeforeRemoving(t *testing.T) {
	h := newPrimaryHarness(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
		t.Fatalf("enable: %v", err)
	}
	h.calls = nil
	h.systemctlErrFor = func(args []string) error {
		if len(args) >= 3 && args[1] == "stop" && args[2] == "omaseal-sync.service" {
			return errors.New("dbus unavailable")
		}
		return nil
	}
	progress, err := h.disable("--yes")
	if err == nil || !strings.Contains(err.Error(), "stop omaseal-sync.service") || !strings.Contains(err.Error(), "no files were removed") {
		t.Fatalf("disable error = %v\n%s", err, progress)
	}
	if !strings.Contains(progress, "stopped omaseal-sync.path and omaseal-sync.timer") {
		t.Fatalf("trigger stop did not complete before worker stop failed:\n%s", progress)
	}
	if strings.Contains(progress, "stopped omaseal-sync.service") || strings.Contains(progress, "removed managed sync script") {
		t.Fatalf("disable reported success past failed worker stop:\n%s", progress)
	}
	firstTrigger, thenService := -1, -1
	for i, c := range h.calls {
		if c == "systemctl --user disable --now omaseal-sync.path omaseal-sync.timer" {
			firstTrigger = i
		}
		if c == "systemctl --user stop omaseal-sync.service" {
			thenService = i
		}
	}
	if firstTrigger < 0 || thenService < 0 || thenService != firstTrigger+1 {
		t.Fatalf("systemctl calls not ordered trigger then worker: %v", h.calls)
	}
	paths := h.env.paths
	for _, p := range []string{paths.script, paths.serviceUnit, paths.pathUnit, paths.timerUnit} {
		if _, statErr := os.Stat(p); statErr != nil {
			t.Errorf("managed file %s removed despite failed worker stop: %v", p, statErr)
		}
	}
	if _, err := os.Stat(featureStatePath("tailscale-sync")); err != nil {
		t.Fatalf("state removed despite failed worker stop: %v", err)
	}
	cfg, err := loadConfig()
	if err != nil || cfg.TailscaleSync == nil || cfg.TailscaleSync.Role != "primary" ||
		len(cfg.TailscaleSync.Hosts) != 1 || cfg.TailscaleSync.Hosts[0] != "replica-b" {
		t.Fatalf("config changed despite failed worker stop: cfg=%+v err=%v", cfg, err)
	}
}

func TestTailscalePrimaryStateSaveFailureRollsBackAndRetries(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission-based failure injection requires a non-root Unix user")
	}
	h := newPrimaryHarness(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	h.sshDocs["replica-c"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
		t.Fatalf("initial enable: %v", err)
	}
	paths := h.env.paths
	initialPaths := []string{paths.script, paths.serviceUnit, paths.pathUnit, paths.timerUnit}
	before := map[string][]byte{}
	for _, p := range initialPaths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		before[p] = raw
	}
	stateBefore, err := loadFeatureState("tailscale-sync")
	if err != nil {
		t.Fatal(err)
	}
	featuresDir := filepath.Dir(featureStatePath("tailscale-sync"))
	if err := os.Chmod(featuresDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(featuresDir, 0o700) })
	_, err = h.enable("--role", "primary", "--hosts", "replica-b,replica-c", "--yes")
	if err == nil || !strings.Contains(err.Error(), "save feature state") {
		t.Fatalf("enable with unwritable state dir: err=%v", err)
	}
	for _, p := range initialPaths {
		got, readErr := os.ReadFile(p)
		if readErr != nil || !bytes.Equal(got, before[p]) {
			t.Fatalf("managed file %s was not rolled back after state save failure: err=%v\n--- got ---\n%s\n--- want ---\n%s", p, readErr, got, before[p])
		}
	}
	stateAfter, err := loadFeatureState("tailscale-sync")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stateAfter, stateBefore) {
		t.Fatalf("feature state changed despite failed save:\n--- got ---\n%+v\n--- want ---\n%+v", stateAfter, stateBefore)
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Replica || cfg.TailscaleSync == nil || cfg.TailscaleSync.Role != "primary" ||
		len(cfg.TailscaleSync.Hosts) != 1 || cfg.TailscaleSync.Hosts[0] != "replica-b" {
		t.Fatalf("config saved failed hosts before state commit: %+v tailscale=%+v", cfg, cfg.TailscaleSync)
	}
	if err := os.Chmod(featuresDir, 0o700); err != nil {
		t.Fatal(err)
	}
	progress, err := h.enable("--role", "primary", "--hosts", "replica-b,replica-c", "--yes")
	if err != nil {
		t.Fatalf("retry after restoring state dir: %v\n%s", err, progress)
	}
	wantService := tailscaleServiceUnit([]string{"replica-b", "replica-c"}, paths)
	if got, err := os.ReadFile(paths.serviceUnit); err != nil || !bytes.Equal(got, wantService) {
		t.Fatalf("retry did not update service unit: err=%v\n%s", err, got)
	}
	stateFinal, err := loadFeatureState("tailscale-sync")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range initialPaths {
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if stateFinal.Files[p] != bytesSHA256(raw) {
			t.Fatalf("final state hash for %s did not match file bytes", p)
		}
	}
	cfg, err = loadConfig()
	if err != nil || cfg.TailscaleSync == nil || len(cfg.TailscaleSync.Hosts) != 2 ||
		cfg.TailscaleSync.Hosts[0] != "replica-b" || cfg.TailscaleSync.Hosts[1] != "replica-c" {
		t.Fatalf("retry config hosts = %+v err=%v", cfg.TailscaleSync, err)
	}
}

func TestTailscaleManagedSymlinkSafety(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink setup requires Unix semantics")
	}
	t.Run("ancestor symlink rejected before preflight and adds", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		binDir := filepath.Dir(h.env.paths.script)
		if err := os.MkdirAll(filepath.Dir(binDir), 0o755); err != nil {
			t.Fatal(err)
		}
		extBin := filepath.Join(t.TempDir(), "external-bin")
		if err := os.MkdirAll(extBin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(extBin, binDir); err != nil {
			t.Fatal(err)
		}
		_, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes")
		if err == nil || !strings.Contains(err.Error(), "traverses symlink") {
			t.Fatalf("enable with symlinked ancestor: err=%v", err)
		}
		if len(h.adds) != 0 || len(h.calls) != 0 {
			t.Fatalf("enable mutated before rejecting ancestor symlink: adds=%+v calls=%v", h.adds, h.calls)
		}
		if entries, err := os.ReadDir(extBin); err != nil || len(entries) != 0 {
			t.Fatalf("external bin was modified: entries=%v err=%v", entries, err)
		}
		if _, err := os.Stat(featureStatePath("tailscale-sync")); !os.IsNotExist(err) {
			t.Fatalf("state created despite symlinked ancestor: %v", err)
		}
		cfg, err := loadConfig()
		if err != nil || cfg.Replica || cfg.TailscaleSync != nil {
			t.Fatalf("config changed despite symlinked ancestor: cfg=%+v err=%v", cfg, err)
		}
	})

	t.Run("replaced script symlink refused and left on disable", func(t *testing.T) {
		h := newPrimaryHarness(t)
		h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
		if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
			t.Fatalf("enable: %v", err)
		}
		paths := h.env.paths
		extDir := t.TempDir()
		extScript := filepath.Join(extDir, "omaseal-sync")
		if err := os.WriteFile(extScript, tailscaleSyncScript, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(paths.script); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(extScript, paths.script); err != nil {
			t.Fatal(err)
		}
		h.adds = nil
		h.calls = nil
		_, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes")
		if err == nil || !strings.Contains(err.Error(), "traverses symlink") {
			t.Fatalf("re-enable with symlinked script: err=%v", err)
		}
		if len(h.adds) != 0 || len(h.calls) != 0 {
			t.Fatalf("re-enable mutated before rejecting script symlink: adds=%+v calls=%v", h.adds, h.calls)
		}
		status := h.status(true)
		if status.State != "degraded" {
			t.Fatalf("status with symlinked script = %+v", status)
		}
		if c := checkMap(status)["sync-script"]; c.OK || !strings.Contains(c.Detail, "traverses symlink") {
			t.Fatalf("sync-script check = %+v", c)
		}
		progress, err := h.disable("--yes")
		if err != nil {
			t.Fatalf("disable with symlinked script: %v\n%s", err, progress)
		}
		if !strings.Contains(progress, "left "+paths.script+" in place") {
			t.Fatalf("disable did not report leaving symlink:\n%s", progress)
		}
		if info, err := os.Lstat(paths.script); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("script symlink was changed/removed: info=%v err=%v", info, err)
		}
		got, err := os.ReadFile(extScript)
		if err != nil || !bytes.Equal(got, tailscaleSyncScript) {
			t.Fatalf("external script target changed: err=%v", err)
		}
		if _, err := os.Stat(featureStatePath("tailscale-sync")); !os.IsNotExist(err) {
			t.Fatalf("state should be removed: %v", err)
		}
		cfg, err := loadConfig()
		if err != nil || cfg.TailscaleSync != nil {
			t.Fatalf("config not cleared: cfg=%+v err=%v", cfg, err)
		}
	})
}

func TestTailscaleConcurrentEnableSerializes(t *testing.T) {
	h := newPrimaryHarness(t)
	replicaPub := testRecipientPub(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, replicaPub, true, nil)
	entered := make(chan struct{})
	release := make(chan struct{})
	h.onAdd = func(name, pub string) error {
		close(entered)
		<-release
		if err := h.ns.addRecipient(name, pub); err != nil {
			return err
		}
		return syncRecipientsConfig(h.ns)
	}
	type enableResult struct {
		progress string
		err      error
	}
	primaryDone := make(chan enableResult, 1)
	go func() {
		progress, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes")
		primaryDone <- enableResult{progress: progress, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("primary did not reach recipient registration")
	}
	ns := newNativeStoreAt(h.env.paths.storeDir, h.env.runtimeDir)
	replicaRT := newReplicaRuntime(h.env, ns, false, nil)
	replicaDone := make(chan error, 1)
	replicaStarted := make(chan struct{})
	go func() {
		close(replicaStarted)
		var buf bytes.Buffer
		replicaDone <- enableTailscaleSyncWithRuntime(replicaRT, []string{"--role", "replica"}, &buf)
	}()
	<-replicaStarted
	select {
	case err := <-replicaDone:
		close(release)
		t.Fatalf("replica enable completed while primary held operation lock: %v", err)
	case <-time.After(400 * time.Millisecond):
	}
	cfg, err := loadConfig()
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	if cfg.Replica || cfg.TailscaleSync != nil {
		close(release)
		t.Fatalf("replica wrote config while primary held lock: %+v", cfg)
	}
	close(release)
	var primary enableResult
	select {
	case primary = <-primaryDone:
	case <-time.After(5 * time.Second):
		t.Fatal("primary enable did not finish after release")
	}
	if primary.err != nil {
		t.Fatalf("primary enable: %v\n%s", primary.err, primary.progress)
	}
	select {
	case err := <-replicaDone:
		if err == nil || !strings.Contains(err.Error(), "disable tailscale-sync") {
			t.Fatalf("replica error after primary commit = %v, want disable-first guidance", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("replica enable did not return after primary released lock")
	}
	cfg, err = loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Replica || cfg.TailscaleSync == nil || cfg.TailscaleSync.Role != "primary" ||
		len(cfg.TailscaleSync.Hosts) != 1 || cfg.TailscaleSync.Hosts[0] != "replica-b" {
		t.Fatalf("final config = %+v tailscale=%+v", cfg, cfg.TailscaleSync)
	}
	if len(cfg.Recipients) != 1 || cfg.Recipients[0].Name != "replica-b" || cfg.Recipients[0].Pubkey != replicaPub {
		t.Fatalf("final recipients = %+v", cfg.Recipients)
	}
	state, err := loadFeatureState("tailscale-sync")
	if err != nil || len(state.Files) != 4 {
		t.Fatalf("final feature state = %+v err=%v", state, err)
	}
}

func TestTailscaleDisableStopsRunningUnitsWithoutUnitFiles(t *testing.T) {
	h := newPrimaryHarness(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
		t.Fatalf("enable: %v", err)
	}
	paths := h.env.paths
	for _, p := range []string{paths.serviceUnit, paths.pathUnit, paths.timerUnit} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	h.workerStatus = "ActiveState=activating\n"
	h.calls = nil
	if progress, err := h.disable("--yes"); err != nil {
		t.Fatalf("disable: %v\n%s", err, progress)
	}
	calls := strings.Join(h.calls, "\n")
	for _, unit := range []string{"omaseal-sync.path", "omaseal-sync.timer", "omaseal-sync.service"} {
		if !strings.Contains(calls, "systemctl --user stop "+unit) {
			t.Errorf("%s was not stopped: %v", unit, h.calls)
		}
	}
}

func TestTailscalePrimaryReportsInitialSyncFailure(t *testing.T) {
	h := newPrimaryHarness(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	h.systemctlErrFor = func(args []string) error {
		if args[1] == "restart" {
			return errors.New("exit status 1")
		}
		return nil
	}
	_, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes")
	if err == nil || !strings.Contains(err.Error(), "initial sync failed") {
		t.Fatalf("enable error = %v", err)
	}
}

func TestTailscaleDisableWithOneTriggerFileMissing(t *testing.T) {
	h := newPrimaryHarness(t)
	h.sshDocs["replica-b"] = remoteDocJSON(t, testRecipientPub(t), true, nil)
	if _, err := h.enable("--role", "primary", "--hosts", "replica-b", "--yes"); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if err := os.Remove(h.env.paths.pathUnit); err != nil {
		t.Fatal(err)
	}
	h.calls = nil
	if progress, err := h.disable("--yes"); err != nil {
		t.Fatalf("disable: %v\n%s", err, progress)
	}
	calls := strings.Join(h.calls, "\n")
	if !strings.Contains(calls, "systemctl --user disable --now omaseal-sync.timer") ||
		strings.Contains(calls, "disable --now omaseal-sync.path") {
		t.Fatalf("disable named a unit with no file: %v", h.calls)
	}
}
