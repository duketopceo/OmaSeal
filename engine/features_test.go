package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHermesYAMLRoundTripBlockList(t *testing.T) {
	baseline := `# header
model: gpt-5
plugins:
  # keep comment
  enabled:
    - herdr-agent-state # keep inline
    - orca-status
  other: true
secrets:
  openai:
    enabled: true
    env:
      OPENAI_API_KEY: "keychain/openai"
# footer
`
	mappings := []hermesEnvMapping{{Name: "OPENROUTER_API_KEY", Ref: "openrouter/default"}}
	enabled, err := enableHermesYAML([]byte(baseline), mappings)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	view, err := parseHermesSecretView(enabled)
	if err != nil {
		t.Fatalf("parse enabled: %v", err)
	}
	if !view.PluginEnabled || !view.SecretPresent || !view.SecretEnabled || !view.OverrideEnabled {
		t.Fatalf("unexpected enabled view: %+v", view)
	}
	if got := view.Env["OPENROUTER_API_KEY"]; got != "openrouter/default" {
		t.Fatalf("mapping = %q, want openrouter/default", got)
	}
	text := string(enabled)
	for _, want := range []string{
		"# header",
		"  # keep comment",
		"    - herdr-agent-state # keep inline",
		"    - orca-status",
		"  other: true",
		`      OPENAI_API_KEY: "keychain/openai"`,
		"# footer",
		`      OPENROUTER_API_KEY: "openrouter/default"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("enabled YAML missing %q:\n%s", want, text)
		}
	}
	again, err := enableHermesYAML(enabled, mappings)
	if err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if string(again) != text {
		t.Fatalf("enable is not idempotent:\n--- once ---\n%s\n--- twice ---\n%s", text, again)
	}
	disabled, err := disableHermesYAML(enabled)
	if err != nil {
		t.Fatalf("disable: %v", err)
	}
	if string(disabled) != baseline {
		t.Fatalf("disable did not restore baseline byte-for-byte:\n--- got ---\n%s\n--- want ---\n%s", disabled, baseline)
	}
}

func TestHermesYAMLInlineListRoundTrip(t *testing.T) {
	baseline := "# head\nplugins:\n  enabled: [herdr-agent-state, orca-status] # keep me\nsecrets:\n  other:\n    enabled: true\n# end\n"
	enabled, err := enableHermesYAML([]byte(baseline), []hermesEnvMapping{{Name: "API_KEY", Ref: "svc/acct"}})
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !strings.Contains(string(enabled), "enabled: [herdr-agent-state, orca-status, omaseal] # keep me") {
		t.Fatalf("inline list was restyled or not appended:\n%s", enabled)
	}
	again, err := enableHermesYAML(enabled, []hermesEnvMapping{{Name: "API_KEY", Ref: "svc/acct"}})
	if err != nil || string(again) != string(enabled) {
		t.Fatalf("re-enable not idempotent: err=%v\n%s", err, again)
	}
	disabled, err := disableHermesYAML(enabled)
	if err != nil {
		t.Fatalf("disable: %v", err)
	}
	if string(disabled) != baseline {
		t.Fatalf("disable did not restore baseline:\n--- got ---\n%s\n--- want ---\n%s", disabled, baseline)
	}
}

func TestHermesYAMLQuotedKeys(t *testing.T) {
	baseline := `# head
"plugins":
  "enabled": [herdr-agent-state]
"secrets":
  "openai":
    "enabled": true
    "env":
      "OPENAI_API_KEY": "keychain/openai"
# tail
`
	enabled, err := enableHermesYAML([]byte(baseline), []hermesEnvMapping{{Name: "API_KEY", Ref: "svc/acct"}})
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	text := string(enabled)
	for _, want := range []string{
		`"plugins":`,
		`"secrets":`,
		`  "enabled": [herdr-agent-state, omaseal]`,
		`  "openai":`,
		`      "OPENAI_API_KEY": "keychain/openai"`,
		`      API_KEY: "svc/acct"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("enabled YAML missing %q:\n%s", want, text)
		}
	}
	view, err := parseHermesSecretView(enabled)
	if err != nil {
		t.Fatalf("parse enabled: %v", err)
	}
	if !view.PluginEnabled || !view.SecretEnabled || view.Env["API_KEY"] != "svc/acct" {
		t.Fatalf("unexpected view: %+v", view)
	}
	again, err := enableHermesYAML(enabled, []hermesEnvMapping{{Name: "API_KEY", Ref: "svc/acct"}})
	if err != nil || string(again) != text {
		t.Fatalf("re-enable not idempotent: err=%v\n%s", err, again)
	}
	disabled, err := disableHermesYAML(enabled)
	if err != nil {
		t.Fatalf("disable: %v", err)
	}
	if string(disabled) != baseline {
		t.Fatalf("disable did not restore quoted-key baseline byte-for-byte:\n--- got ---\n%s\n--- want ---\n%s", disabled, baseline)
	}
}

func TestHermesYAMLIndentlessSequence(t *testing.T) {
	baseline := `# head
plugins:
  enabled:
  - other-plugin
  other: true
secrets:
  existing:
    enabled: true
# tail
`
	enabled, err := enableHermesYAML([]byte(baseline), []hermesEnvMapping{{Name: "API_KEY", Ref: "svc/acct"}})
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	text := string(enabled)
	if !strings.Contains(text, "  enabled:\n  - other-plugin\n  - omaseal\n") {
		t.Fatalf("indentless sequence was not preserved:\n%s", text)
	}
	if strings.Contains(text, "\n    - omaseal") {
		t.Fatalf("enable mixed indentation into indentless sequence:\n%s", text)
	}
	view, err := parseHermesSecretView(enabled)
	if err != nil {
		t.Fatalf("parse enabled: %v", err)
	}
	if !view.PluginEnabled || !view.SecretEnabled || view.Env["API_KEY"] != "svc/acct" {
		t.Fatalf("unexpected view: %+v", view)
	}
	again, err := enableHermesYAML(enabled, []hermesEnvMapping{{Name: "API_KEY", Ref: "svc/acct"}})
	if err != nil || string(again) != text {
		t.Fatalf("re-enable not idempotent: err=%v\n%s", err, again)
	}
	disabled, err := disableHermesYAML(enabled)
	if err != nil {
		t.Fatalf("disable: %v", err)
	}
	if string(disabled) != baseline {
		t.Fatalf("disable did not restore indentless baseline byte-for-byte:\n--- got ---\n%s\n--- want ---\n%s", disabled, baseline)
	}
}

func TestHermesYAMLMergesExistingBlock(t *testing.T) {
	input := `model: x
plugins:
  enabled:
    - omaseal # already
secrets:
  openai:
    enabled: true
    env:
      OPENAI_API_KEY: "keychain/openai"
  omaseal:
    enabled: false # toggle me
    env:
      OPENAI_API_KEY: "old/ref" # keep ref comment
      EXISTING: "svc/existing" # update this
    extra_flag: true # keep unknown field
`
	mappings := []hermesEnvMapping{
		{Name: "EXISTING", Ref: "svc/updated"},
		{Name: "NEW_KEY", Ref: "svc/new"},
	}
	out, err := enableHermesYAML([]byte(input), mappings)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	text := string(out)
	for _, want := range []string{
		"    - omaseal # already",
		"    enabled: true # toggle me",
		`      OPENAI_API_KEY: "old/ref" # keep ref comment`,
		`      EXISTING: "svc/updated" # update this`,
		`      NEW_KEY: "svc/new"`,
		"    extra_flag: true # keep unknown field",
		`      OPENAI_API_KEY: "keychain/openai"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("merged YAML missing %q:\n%s", want, text)
		}
	}
	view, err := parseHermesSecretView(out)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !view.PluginEnabled || !view.SecretEnabled || view.OverrideEnabled {
		t.Fatalf("unexpected view: %+v", view)
	}
	if view.Env["OPENAI_API_KEY"] != "old/ref" || view.Env["EXISTING"] != "svc/updated" || view.Env["NEW_KEY"] != "svc/new" {
		t.Fatalf("unexpected env mappings: %+v", view.Env)
	}
	again, err := enableHermesYAML(out, mappings)
	if err != nil || string(again) != text {
		t.Fatalf("merge not idempotent: err=%v\n%s", err, again)
	}
	disabled, err := disableHermesYAML(out)
	if err != nil {
		t.Fatalf("disable: %v", err)
	}
	disabledText := string(disabled)
	for _, want := range []string{
		"  enabled: []",
		`      OPENAI_API_KEY: "keychain/openai"`,
		"model: x",
	} {
		if !strings.Contains(disabledText, want) {
			t.Errorf("disabled YAML missing %q:\n%s", want, disabledText)
		}
	}
	for _, gone := range []string{"omaseal", "extra_flag", "NEW_KEY", "old/ref"} {
		if strings.Contains(disabledText, gone) {
			t.Errorf("disabled YAML still contains %q:\n%s", gone, disabledText)
		}
	}
}

func TestHermesYAMLNewAndEmptyBlocks(t *testing.T) {
	t.Run("new blocks", func(t *testing.T) {
		out, err := enableHermesYAML([]byte("model: gpt-5\n# tail\n"), []hermesEnvMapping{{Name: "API_KEY", Ref: "svc/acct"}})
		if err != nil {
			t.Fatalf("enable: %v", err)
		}
		text := string(out)
		for _, want := range []string{
			"model: gpt-5",
			"# tail",
			"plugins:",
			"  enabled:",
			"    - omaseal",
			"secrets:",
			"  omaseal:",
			"    enabled: true",
			"    override_existing: true",
			"    env:",
			`      API_KEY: "svc/acct"`,
		} {
			if !strings.Contains(text, want) {
				t.Errorf("new-block YAML missing %q:\n%s", want, text)
			}
		}
		view, err := parseHermesSecretView(out)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if !view.PluginEnabled || !view.SecretPresent || !view.SecretEnabled || !view.OverrideEnabled || view.Env["API_KEY"] != "svc/acct" {
			t.Fatalf("unexpected view: %+v", view)
		}
		if strings.Contains(text, "omaseal://") {
			t.Fatalf("canonical stanza should use service/account, got:\n%s", text)
		}
	})
	t.Run("empty block keys", func(t *testing.T) {
		out, err := enableHermesYAML([]byte("plugins:\nsecrets:\n"), []hermesEnvMapping{{Name: "API_KEY", Ref: "svc/acct"}})
		if err != nil {
			t.Fatalf("enable: %v", err)
		}
		text := string(out)
		if strings.Count(text, "plugins:") != 1 || strings.Count(text, "secrets:") != 1 {
			t.Fatalf("empty blocks produced duplicate keys:\n%s", text)
		}
		view, err := parseHermesSecretView(out)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if !view.PluginEnabled || !view.SecretEnabled || view.Env["API_KEY"] != "svc/acct" {
			t.Fatalf("unexpected view: %+v\n%s", view, text)
		}
	})
	t.Run("null inline blocks", func(t *testing.T) {
		out, err := enableHermesYAML([]byte("plugins: {}\nsecrets: {}\n"), []hermesEnvMapping{{Name: "API_KEY", Ref: "svc/acct"}})
		if err != nil {
			t.Fatalf("enable: %v", err)
		}
		text := string(out)
		if strings.Contains(text, "{}") {
			t.Fatalf("null inline blocks were not converted:\n%s", text)
		}
		view, err := parseHermesSecretView(out)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if !view.PluginEnabled || !view.SecretEnabled || !view.OverrideEnabled {
			t.Fatalf("unexpected view: %+v\n%s", view, text)
		}
	})
}

func TestHermesYAMLRejectsAmbiguousShapes(t *testing.T) {
	mappings := []hermesEnvMapping{{Name: "API_KEY", Ref: "svc/acct"}}
	enableCases := []struct {
		name string
		in   string
		want string
	}{
		{"inline plugins map", "plugins: {enabled: [other]}\n", "inline YAML map"},
		{"inline secrets map", "secrets: {other: {}}\n", "inline YAML map"},
		{"inline secrets.omaseal map", "secrets:\n  omaseal: {env: {A: \"svc/acct\"}}\n", "inline YAML map"},
		{"inline env map", "secrets:\n  omaseal:\n    enabled: true\n    env: {API: \"svc/acct\"}\n", "inline map"},
		{"nested env", "secrets:\n  omaseal:\n    enabled: true\n    env:\n      API:\n        nested: true\n", "nested structure"},
		{"enabled block", "secrets:\n  omaseal:\n    enabled:\n      - true\n", "enabled is not a scalar"},
		{"enabled scalar", "plugins:\n  enabled: notalist\nsecrets:\n", "not a YAML list"},
		{"tab indent", "plugins:\n\tenabled: [other]\n", "tab indentation"},
	}
	for _, tc := range enableCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := enableHermesYAML([]byte(tc.in), mappings)
			if err == nil {
				t.Fatalf("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err, tc.want)
			}
		})
	}
	disableCases := []struct {
		name string
		in   string
	}{
		{"inline plugins map", "plugins: {enabled: [omaseal]}\nsecrets:\n"},
		{"inline secrets map", "plugins:\nsecrets: {omaseal: {enabled: true}}\n"},
		{"inline secrets.omaseal map", "plugins:\nsecrets:\n  omaseal: {enabled: true}\n"},
		{"tab indent", "plugins:\n\tenabled: [omaseal]\n"},
	}
	for _, tc := range disableCases {
		t.Run("disable "+tc.name, func(t *testing.T) {
			if _, err := disableHermesYAML([]byte(tc.in)); err == nil {
				t.Fatalf("expected error")
			}
		})
	}
}

func TestHermesYAMLDisableOnlyOmasealAndNoOp(t *testing.T) {
	in := "plugins:\n  enabled: [omaseal] # only\nsecrets:\n  omaseal:\n    enabled: true\n    env:\n      A: \"svc/acct\"\n# keep\n"
	out, err := disableHermesYAML([]byte(in))
	if err != nil {
		t.Fatalf("disable: %v", err)
	}
	want := "plugins:\n  enabled: [] # only\nsecrets:\n# keep\n"
	if string(out) != want {
		t.Fatalf("disable = %q, want %q", out, want)
	}
	again, err := disableHermesYAML(out)
	if err != nil || string(again) != want {
		t.Fatalf("second disable changed output: err=%v out=%q", err, again)
	}
}

func TestHermesEnvMappingValidation(t *testing.T) {
	got, err := parseHermesEnvMappings([]string{
		"OPENROUTER_API_KEY=openrouter/default",
		"OTHER=OMASEAL://svc/team/key",
		"LOWER=svc/acct",
	})
	if err != nil {
		t.Fatalf("valid mappings rejected: %v", err)
	}
	want := []hermesEnvMapping{
		{Name: "OPENROUTER_API_KEY", Ref: "openrouter/default"},
		{Name: "OTHER", Ref: "svc/team/key"},
		{Name: "LOWER", Ref: "svc/acct"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d mappings, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("mapping %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	badSpecs := [][]string{
		{"NO_EQUALS"},
		{"1BAD=svc/acct"},
		{"BAD-NAME=svc/acct"},
		{"=svc/acct"},
		{"A=svc"},
		{"A=/acct"},
		{"A=svc/"},
		{"A=svc/acct;rm"},
		{"A=sv c/acct"},
		{"A=svc/acct", "A=svc/other"},
	}
	for _, specs := range badSpecs {
		if _, err := parseHermesEnvMappings(specs); err == nil {
			t.Errorf("expected error for specs %v", specs)
		}
	}

	specs, yes, err := parseHermesEnableFlags([]string{"--yes", "--env", "A=svc/acct", "--env=B=svc/two"})
	if err != nil || !yes || len(specs) != 2 {
		t.Fatalf("parse flags: specs=%v yes=%v err=%v", specs, yes, err)
	}
	for _, args := range [][]string{
		{"--env"},
		{"--bogus"},
		{"--env", "A=svc/a", "stray"},
	} {
		if _, _, err := parseHermesEnableFlags(args); err == nil {
			t.Errorf("expected flag error for %v", args)
		}
	}
}

func TestFeatureStateOwnership(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	path := filepath.Join(tmp, "bin", "tool")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("one"), 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := loadFeatureState("unit-test")
	if err != nil {
		t.Fatalf("load empty state: %v", err)
	}
	if err := validateManagedTarget(st, path, []byte("one"), false); err == nil {
		t.Fatal("unowned pre-existing file should require adoption")
	}
	if err := validateManagedTarget(st, path, []byte("two"), true); err == nil {
		t.Fatal("unowned file with different bytes should be refused")
	}
	if err := validateManagedTarget(st, path, []byte("one"), true); err != nil {
		t.Fatalf("identical unowned file should be adoptable: %v", err)
	}
	if err := writeManagedFile(&st, path, []byte("one"), 0o755, true); err != nil {
		t.Fatalf("adopt identical file: %v", err)
	}
	if len(st.Files) != 1 || st.Files[path] != bytesSHA256([]byte("one")) {
		t.Fatalf("unexpected ownership state: %+v", st.Files)
	}

	if err := os.WriteFile(path, []byte("changed"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := validateManagedTarget(st, path, []byte("two"), true); err == nil || !strings.Contains(err.Error(), "modified after OmaSeal installed it") {
		t.Fatalf("modified owned file should be refused, got %v", err)
	}
	left, errs := removeManagedFiles(&st, ownedPaths(st))
	if len(errs) != 0 || len(left) != 1 || left[0] != path {
		t.Fatalf("modified file should be left: left=%v errs=%v", left, errs)
	}
	if _, ok := st.Files[path]; !ok {
		t.Fatal("modified file should remain recorded as owned")
	}

	if err := os.WriteFile(path, []byte("one"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeManagedFile(&st, path, []byte("two"), 0o755, true); err != nil {
		t.Fatalf("upgrade unmodified owned file: %v", err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "two" {
		t.Fatalf("upgraded content = %q err=%v", raw, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("mode = %v err=%v, want 0755", info.Mode().Perm(), err)
		}
	}
	left, errs = removeManagedFiles(&st, ownedPaths(st))
	if len(errs) != 0 || len(left) != 0 {
		t.Fatalf("clean file should be removed: left=%v errs=%v", left, errs)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file still exists after clean remove: %v", err)
	}
	if len(st.Files) != 0 {
		t.Fatalf("ownership map not cleared: %+v", st.Files)
	}
}

func TestFeatureStateSaveLoad(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	before := false
	st := featureOwnedState{
		Files:         map[string]string{"/a": "hash-a", "/b": "hash-b"},
		ReplicaBefore: &before,
	}
	if err := saveFeatureState("unit-test", st); err != nil {
		t.Fatalf("save: %v", err)
	}
	path := featureStatePath("unit-test")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("state mode = %o, want 0600", info.Mode().Perm())
		}
	}
	loaded, err := loadFeatureState("unit-test")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(loaded.Files) != 2 || loaded.Files["/a"] != "hash-a" || loaded.ReplicaBefore == nil || *loaded.ReplicaBefore {
		t.Fatalf("unexpected loaded state: %+v", loaded)
	}
	if err := removeFeatureState("unit-test"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := removeFeatureState("unit-test"); err != nil {
		t.Fatalf("remove missing should be no-op: %v", err)
	}
	empty, err := loadFeatureState("unit-test")
	if err != nil || len(empty.Files) != 0 {
		t.Fatalf("load after remove: %+v err=%v", empty, err)
	}
}

type hermesTestEnv struct {
	home       string
	hermesHome string
	binDir     string
	configPath string
}

func newHermesTestEnv(t *testing.T) hermesTestEnv {
	t.Helper()
	home := t.TempDir()
	hermesHome := filepath.Join(home, ".hermes")
	if err := os.MkdirAll(hermesHome, 0o755); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(binDir, "omaseal")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("HERMES_HOME", hermesHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, ".run"))
	t.Setenv("PATH", binDir)
	return hermesTestEnv{
		home:       home,
		hermesHome: hermesHome,
		binDir:     binDir,
		configPath: filepath.Join(hermesHome, "config.yaml"),
	}
}

func (e hermesTestEnv) writeConfig(t *testing.T, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(e.configPath, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(e.configPath, mode); err != nil {
		t.Fatal(err)
	}
}

func (e hermesTestEnv) pluginDir() string {
	return filepath.Join(e.hermesHome, "plugins", hermesPluginDirName)
}

const hermesTestBaseline = `# user header
model: gpt-test
plugins:
  # keep this comment
  enabled:
    - herdr-agent-state # keep entry
  other: true
secrets:
  openai:
    enabled: true
    env:
      OPENAI_API_KEY: "keychain/openai"
# tail comment
`

func runFeatureCLI(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = runFeatures(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func decodeFeatureStatus(t *testing.T, raw string) featureStatus {
	t.Helper()
	var st featureStatus
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("decode feature status JSON: %v\n%s", err, raw)
	}
	return st
}

func checkMap(st featureStatus) map[string]featureCheck {
	out := make(map[string]featureCheck, len(st.Checks))
	for _, c := range st.Checks {
		out[c.Name] = c
	}
	return out
}

func TestHermesFeatureEnableStatusDisable(t *testing.T) {
	env := newHermesTestEnv(t)
	env.writeConfig(t, hermesTestBaseline, 0o640)
	const sentinel = "sk-or-v1-SENTINEL-NEVER-PRINT"
	t.Setenv("OPENROUTER_API_KEY", sentinel)

	code, stdout, stderr := runFeatureCLI("enable", "hermes", "--env", "OPENROUTER_API_KEY=openrouter/default", "--yes", "--json")
	if code != 0 {
		t.Fatalf("enable failed code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	enabled := decodeFeatureStatus(t, stdout)
	if enabled.Name != "hermes" || !enabled.Enabled || enabled.State != "enabled" {
		t.Fatalf("enable status = %+v", enabled)
	}
	if !strings.Contains(stderr, "verified 1 env mapping") || !strings.Contains(stderr, "restart Hermes") {
		t.Fatalf("enable progress missing verification/restart guidance:\n%s", stderr)
	}
	cfgRaw, err := os.ReadFile(env.configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgText := string(cfgRaw)
	for _, want := range []string{
		"# user header",
		"  # keep this comment",
		"    - herdr-agent-state # keep entry",
		"  other: true",
		`      OPENAI_API_KEY: "keychain/openai"`,
		`      OPENROUTER_API_KEY: "openrouter/default"`,
		"# tail comment",
		"override_existing: true",
	} {
		if !strings.Contains(cfgText, want) {
			t.Errorf("config missing %q:\n%s", want, cfgText)
		}
	}
	if info, err := os.Stat(env.configPath); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o640) {
		t.Fatalf("config mode changed: info=%v err=%v", info, err)
	}
	names, err := hermesEmbeddedNames()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		got, err := os.ReadFile(filepath.Join(env.pluginDir(), name))
		if err != nil {
			t.Fatalf("plugin file %s: %v", name, err)
		}
		want, err := hermesEmbeddedFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("plugin file %s does not match embedded asset", name)
		}
	}
	st, err := loadFeatureState("hermes")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Files) != len(names) {
		t.Fatalf("owned Hermes files = %d, want %d: %+v", len(st.Files), len(names), st.Files)
	}
	stateRaw, err := os.ReadFile(featureStatePath("hermes"))
	if err != nil {
		t.Fatal(err)
	}
	for label, blob := range map[string]string{
		"stdout": stdout, "stderr": stderr, "config": cfgText, "state": string(stateRaw),
	} {
		if strings.Contains(blob, sentinel) {
			t.Fatalf("%s leaked the secret value", label)
		}
	}

	code, stdout, stderr = runFeatureCLI("status", "hermes", "--json")
	if code != 0 {
		t.Fatalf("status failed code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	status := decodeFeatureStatus(t, stdout)
	if !status.Enabled || status.State != "enabled" || status.Summary != "enabled with 1 env mapping(s)" {
		t.Fatalf("status = %+v", status)
	}
	checks := checkMap(status)
	for _, name := range []string{
		"hermes-home", "hermes-config", "hermes-yaml", "omaseal-binary",
		"plugin-enabled", "secrets-config", "env-mappings", "plugin-files",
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

	code, stdout, stderr = runFeatureCLI("list", "--json")
	if code != 0 {
		t.Fatalf("list --json failed code=%d stderr=%s", code, stderr)
	}
	var rows []featureStatus
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("decode list JSON: %v\n%s", err, stdout)
	}
	if len(rows) != 2 || rows[0].Name != "hermes" || rows[1].Name != "tailscale-sync" {
		t.Fatalf("list rows = %+v", rows)
	}
	for _, r := range rows {
		if len(r.Checks) != 0 {
			t.Errorf("fast list should omit checks, got %+v", r.Checks)
		}
	}
	code, stdout, _ = runFeatureCLI("--json")
	if code != 0 || !strings.Contains(stdout, `"name": "hermes"`) {
		t.Fatalf("leading --json shorthand failed: code=%d out=%s", code, stdout)
	}

	code, stdout, stderr = runFeatureCLI("enable", "hermes", "--env", "ANOTHER_API_KEY=svc/acct", "--yes", "--json")
	if code != 0 {
		t.Fatalf("second enable failed code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	cfgRaw, err = os.ReadFile(env.configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgText = string(cfgRaw)
	for _, want := range []string{
		`      OPENROUTER_API_KEY: "openrouter/default"`,
		`      ANOTHER_API_KEY: "svc/acct"`,
	} {
		if !strings.Contains(cfgText, want) {
			t.Errorf("merged config missing %q:\n%s", want, cfgText)
		}
	}
	st, err = loadFeatureState("hermes")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Files) != len(names) {
		t.Fatalf("plugin ownership duplicated on re-enable: %+v", st.Files)
	}

	// Missing binary must degrade status rather than pretend the feature works.
	emptyBin := filepath.Join(env.home, "empty-bin")
	if err := os.MkdirAll(emptyBin, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", emptyBin)
	code, stdout, _ = runFeatureCLI("status", "hermes", "--json")
	if code != 0 {
		t.Fatalf("status with missing binary failed code=%d out=%s", code, stdout)
	}
	degraded := decodeFeatureStatus(t, stdout)
	if degraded.State != "degraded" || degraded.Enabled {
		t.Fatalf("missing binary status = %+v", degraded)
	}
	if c := checkMap(degraded)["omaseal-binary"]; c.OK {
		t.Fatalf("omaseal-binary should fail when PATH lacks omaseal: %+v", c)
	}
	if !strings.Contains(degraded.Summary, "omaseal binary not on PATH") {
		t.Fatalf("degraded summary = %q", degraded.Summary)
	}
	t.Setenv("PATH", env.binDir)

	code, stdout, stderr = runFeatureCLI("disable", "hermes", "--json")
	if code != 0 {
		t.Fatalf("disable failed code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	disabled := decodeFeatureStatus(t, stdout)
	if disabled.Name != "hermes" || disabled.Enabled || disabled.State != "disabled" {
		t.Fatalf("disable status = %+v", disabled)
	}
	if strings.Contains(stdout+stderr, sentinel) {
		t.Fatal("disable output leaked the secret value")
	}
	cfgRaw, err = os.ReadFile(env.configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgText = string(cfgRaw)
	for _, want := range []string{"# user header", "    - herdr-agent-state # keep entry", "  other: true", "# tail comment"} {
		if !strings.Contains(cfgText, want) {
			t.Errorf("disabled config missing unrelated %q:\n%s", want, cfgText)
		}
	}
	if strings.Contains(cfgText, "omaseal") {
		t.Fatalf("disabled config still contains omaseal:\n%s", cfgText)
	}
	if info, err := os.Stat(env.configPath); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o640) {
		t.Fatalf("config mode changed on disable: info=%v err=%v", info, err)
	}
	if _, err := os.Stat(env.pluginDir()); !os.IsNotExist(err) {
		t.Fatalf("managed plugin directory should be removed, err=%v", err)
	}
	if _, err := os.Stat(featureStatePath("hermes")); !os.IsNotExist(err) {
		t.Fatalf("feature state should be removed, err=%v", err)
	}
}

func TestHermesFeatureMissingHomeConfigAndPreflightFlags(t *testing.T) {
	env := newHermesTestEnv(t)
	if err := os.RemoveAll(env.hermesHome); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runFeatureCLI("status", "hermes", "--json")
	if code != 0 {
		t.Fatalf("status missing home failed code=%d out=%s", code, stdout)
	}
	st := decodeFeatureStatus(t, stdout)
	if st.State != "disabled" || !strings.Contains(st.Summary, "Hermes home not found") {
		t.Fatalf("missing home status = %+v", st)
	}
	if c := checkMap(st)["hermes-home"]; c.OK {
		t.Fatalf("hermes-home check should fail: %+v", c)
	}
	code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "A=svc/acct", "--yes")
	if code != 1 || !strings.Contains(stderr, "does not exist") {
		t.Fatalf("enable missing home: code=%d stderr=%s", code, stderr)
	}

	if err := os.MkdirAll(env.hermesHome, 0o755); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ = runFeatureCLI("status", "hermes", "--json")
	st = decodeFeatureStatus(t, stdout)
	if code != 0 || st.State != "disabled" || !strings.Contains(st.Summary, "Hermes config not found") {
		t.Fatalf("missing config status = %+v code=%d", st, code)
	}
	if c := checkMap(st)["hermes-config"]; c.OK {
		t.Fatalf("hermes-config check should fail: %+v", c)
	}
	code, _, stderr = runFeatureCLI("enable", "hermes", "--env", "A=svc/acct", "--yes")
	if code != 1 || !strings.Contains(stderr, "does not exist") {
		t.Fatalf("enable missing config: code=%d stderr=%s", code, stderr)
	}
	if _, err := os.Stat(env.pluginDir()); !os.IsNotExist(err) {
		t.Fatalf("enable created plugin files without config: %v", err)
	}

	env.writeConfig(t, hermesTestBaseline, 0o644)
	before, err := os.ReadFile(env.configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"unknown flag", []string{"enable", "hermes", "--bogus"}, "unknown flag"},
		{"missing mapping", []string{"enable", "hermes", "--yes"}, "no env mappings configured"},
		{"invalid mapping", []string{"enable", "hermes", "--env", "BAD=svc", "--yes"}, "must be service/account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runFeatureCLI(tc.args...)
			if code != 1 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("code=%d stderr=%s, want substring %q", code, stderr, tc.want)
			}
			after, err := os.ReadFile(env.configPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, before) {
				t.Fatalf("config changed on rejected command:\n%s", after)
			}
			if _, err := os.Stat(env.pluginDir()); !os.IsNotExist(err) {
				t.Fatalf("plugin files created on rejected command: %v", err)
			}
		})
	}
}

func TestHermesFeatureAmbiguousConfigFailsBeforeChanges(t *testing.T) {
	env := newHermesTestEnv(t)
	body := "plugins:\n  enabled: [omaseal]\nsecrets:\n  omaseal:\n    enabled: true\n    env: {API_KEY: \"svc/acct\"}\n"
	env.writeConfig(t, body, 0o644)
	code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "OTHER=svc/acct", "--yes")
	if code != 1 || !strings.Contains(stderr, "inline or nested map") {
		t.Fatalf("enable inline env: code=%d stderr=%s", code, stderr)
	}
	raw, err := os.ReadFile(env.configPath)
	if err != nil || string(raw) != body {
		t.Fatalf("config changed on ambiguous shape: err=%v\n%s", err, raw)
	}
	if _, err := os.Stat(env.pluginDir()); !os.IsNotExist(err) {
		t.Fatalf("plugin dir created on ambiguous shape: %v", err)
	}
	if _, err := os.Stat(featureStatePath("hermes")); !os.IsNotExist(err) {
		t.Fatalf("state created on ambiguous shape: %v", err)
	}
}

func TestHermesFeatureInteractiveMappings(t *testing.T) {
	env := newHermesTestEnv(t)
	env.writeConfig(t, "model: gpt-test\n", 0o644)
	oldTTY := stdinIsTTY
	oldReader := setupReader
	stdinIsTTY = func() bool { return true }
	setupReader = bufio.NewReader(strings.NewReader("OPENROUTER_API_KEY=openrouter/default\n\n"))
	t.Cleanup(func() {
		stdinIsTTY = oldTTY
		setupReader = oldReader
	})
	code, stdout, stderr := runFeatureCLI("enable", "hermes")
	if code != 0 {
		t.Fatalf("interactive enable failed code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	raw, err := os.ReadFile(env.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `      OPENROUTER_API_KEY: "openrouter/default"`) {
		t.Fatalf("interactive mapping not written:\n%s", raw)
	}
}

func TestHermesFeatureOutdatedUpgradeAndModifiedRefusal(t *testing.T) {
	env := newHermesTestEnv(t)
	env.writeConfig(t, hermesTestBaseline, 0o644)
	code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
	if code != 0 {
		t.Fatalf("initial enable failed code=%d stderr=%s", code, stderr)
	}
	initPath := filepath.Join(env.pluginDir(), "__init__.py")
	initWant, err := hermesEmbeddedFile("__init__.py")
	if err != nil {
		t.Fatal(err)
	}
	old := []byte("# old managed plugin\n")
	if err := os.WriteFile(initPath, old, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := loadFeatureState("hermes")
	if err != nil {
		t.Fatal(err)
	}
	st.Files[initPath] = bytesSHA256(old)
	if err := saveFeatureState("hermes", st); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runFeatureCLI("status", "hermes", "--json")
	if code != 0 {
		t.Fatalf("status outdated failed code=%d", code)
	}
	status := decodeFeatureStatus(t, stdout)
	if status.State != "degraded" {
		t.Fatalf("outdated status = %+v", status)
	}
	if c := checkMap(status)["plugin-files"]; c.OK || !strings.Contains(c.Detail, "outdated") {
		t.Fatalf("outdated plugin check = %+v", c)
	}

	code, stdout, stderr = runFeatureCLI("enable", "hermes", "--yes", "--json")
	if code != 0 {
		t.Fatalf("upgrade enable failed code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if got, err := os.ReadFile(initPath); err != nil || !bytes.Equal(got, initWant) {
		t.Fatalf("outdated plugin was not upgraded: err=%v", err)
	}

	edited := []byte("# user edited plugin\n")
	if err := os.WriteFile(initPath, edited, 0o644); err != nil {
		t.Fatal(err)
	}
	cfgBefore, err := os.ReadFile(env.configPath)
	if err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runFeatureCLI("enable", "hermes", "--yes")
	if code != 1 || !strings.Contains(stderr, "refusing to overwrite") {
		t.Fatalf("enabling over user edit: code=%d stderr=%s", code, stderr)
	}
	if got, _ := os.ReadFile(initPath); !bytes.Equal(got, edited) {
		t.Fatalf("user-edited plugin was overwritten: %q", got)
	}
	cfgAfter, err := os.ReadFile(env.configPath)
	if err != nil || !bytes.Equal(cfgAfter, cfgBefore) {
		t.Fatalf("config changed while plugin overwrite refused: err=%v", err)
	}
	code, stdout, _ = runFeatureCLI("status", "hermes", "--json")
	status = decodeFeatureStatus(t, stdout)
	if code != 0 || status.State != "degraded" || !strings.Contains(status.Summary, "plugin files need attention") {
		t.Fatalf("modified plugin status = %+v", status)
	}
	if c := checkMap(status)["plugin-files"]; c.OK || !strings.Contains(c.Detail, "user-modified") {
		t.Fatalf("modified plugin check = %+v", c)
	}

	code, stdout, stderr = runFeatureCLI("disable", "hermes", "--json")
	if code != 0 {
		t.Fatalf("disable modified failed code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if got, _ := os.ReadFile(initPath); !bytes.Equal(got, edited) {
		t.Fatalf("disable removed or changed modified plugin: %q", got)
	}
	if !strings.Contains(stderr, "left "+initPath+" in place") {
		t.Fatalf("disable did not report left modified file:\n%s", stderr)
	}
	for _, name := range []string{"plugin.yaml", "omaseal_source.py"} {
		if _, err := os.Stat(filepath.Join(env.pluginDir(), name)); !os.IsNotExist(err) {
			t.Fatalf("unmodified managed file %s was not removed: %v", name, err)
		}
	}
	cfgRaw, err := os.ReadFile(env.configPath)
	if err != nil || strings.Contains(string(cfgRaw), "omaseal") {
		t.Fatalf("disable did not remove config entries: err=%v\n%s", err, cfgRaw)
	}
}

func TestHermesFeaturePreexistingFilesNotAdoptedOrDeleted(t *testing.T) {
	env := newHermesTestEnv(t)
	env.writeConfig(t, hermesTestBaseline, 0o644)
	if err := os.MkdirAll(env.pluginDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	names, err := hermesEmbeddedNames()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		want, err := hermesEmbeddedFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(env.pluginDir(), name), want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
	if code != 0 {
		t.Fatalf("enable over identical pre-existing plugin failed code=%d stderr=%s", code, stderr)
	}
	st, err := loadFeatureState("hermes")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Files) != 0 {
		t.Fatalf("pre-existing plugin files must not be adopted: %+v", st.Files)
	}
	code, _, stderr = runFeatureCLI("disable", "hermes")
	if code != 0 {
		t.Fatalf("disable failed code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stderr, "no managed Hermes plugin files needed removal") {
		t.Fatalf("unexpected disable message:\n%s", stderr)
	}
	for _, name := range names {
		want, _ := hermesEmbeddedFile(name)
		got, err := os.ReadFile(filepath.Join(env.pluginDir(), name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("pre-existing plugin file %s was changed/removed: err=%v", name, err)
		}
	}
}

func TestHermesFeaturePreservesExternalSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink setup requires Unix semantics")
	}
	env := newHermesTestEnv(t)
	env.writeConfig(t, hermesTestBaseline, 0o644)
	ext := t.TempDir()
	names, err := hermesEmbeddedNames()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		want, err := hermesEmbeddedFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ext, name), want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(env.pluginDir()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ext, env.pluginDir()); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
	if code != 0 || !strings.Contains(stderr, "external symlink") {
		t.Fatalf("enable symlink: code=%d stderr=%s", code, stderr)
	}
	st, err := loadFeatureState("hermes")
	if err != nil || len(st.Files) != 0 {
		t.Fatalf("symlink plugin should remain unmanaged: st=%+v err=%v", st, err)
	}
	code, stdout, _ := runFeatureCLI("status", "hermes", "--json")
	status := decodeFeatureStatus(t, stdout)
	if code != 0 || status.State != "enabled" {
		t.Fatalf("symlink status = %+v code=%d", status, code)
	}
	if c := checkMap(status)["plugin-files"]; !c.OK || !strings.Contains(c.Detail, "external symlink") {
		t.Fatalf("symlink plugin check = %+v", c)
	}
	code, stdout, stderr = runFeatureCLI("disable", "hermes", "--json")
	if code != 0 || !strings.Contains(stderr, "left external plugin symlink") {
		t.Fatalf("disable symlink: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if info, err := os.Lstat(env.pluginDir()); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("external symlink was removed: info=%v err=%v", info, err)
	}
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(ext, name)); err != nil {
			t.Fatalf("external plugin file %s was removed: %v", name, err)
		}
	}
}

func TestHermesFeatureExternalSymlinkMissingFilesUnhealthy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink setup requires Unix semantics")
	}
	configured := `plugins:
  enabled:
    - omaseal
secrets:
  omaseal:
    enabled: true
    override_existing: true
    env:
      API_KEY: "svc/acct"
`
	t.Run("empty external target", func(t *testing.T) {
		env := newHermesTestEnv(t)
		env.writeConfig(t, configured, 0o644)
		ext := t.TempDir()
		if err := os.MkdirAll(filepath.Dir(env.pluginDir()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ext, env.pluginDir()); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := runFeatureCLI("status", "hermes", "--json")
		st := decodeFeatureStatus(t, stdout)
		if code != 0 || st.State != "degraded" || !strings.Contains(st.Summary, "plugin files need attention") {
			t.Fatalf("status = %+v code=%d", st, code)
		}
		if c := checkMap(st)["plugin-files"]; c.OK || !strings.Contains(c.Detail, "missing plugin files") {
			t.Fatalf("plugin-files check = %+v", c)
		}
		code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
		if code != 1 || !strings.Contains(stderr, "missing plugin files") {
			t.Fatalf("enable missing files: code=%d stderr=%s", code, stderr)
		}
		raw, err := os.ReadFile(env.configPath)
		if err != nil || string(raw) != configured {
			t.Fatalf("config changed on rejected enable: err=%v\n%s", err, raw)
		}
		if info, err := os.Lstat(env.pluginDir()); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("external symlink was changed/removed: info=%v err=%v", info, err)
		}
		if _, err := os.Stat(featureStatePath("hermes")); !os.IsNotExist(err) {
			t.Fatalf("state created on rejected enable: %v", err)
		}
		entries, err := os.ReadDir(ext)
		if err != nil || len(entries) != 0 {
			t.Fatalf("external target was modified: entries=%v err=%v", entries, err)
		}
	})

	t.Run("dangling external target", func(t *testing.T) {
		env := newHermesTestEnv(t)
		env.writeConfig(t, configured, 0o644)
		if err := os.MkdirAll(filepath.Dir(env.pluginDir()), 0o755); err != nil {
			t.Fatal(err)
		}
		missingTarget := filepath.Join(t.TempDir(), "absent-plugin")
		if err := os.Symlink(missingTarget, env.pluginDir()); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := runFeatureCLI("status", "hermes", "--json")
		st := decodeFeatureStatus(t, stdout)
		if code != 0 || st.State != "degraded" {
			t.Fatalf("status = %+v code=%d", st, code)
		}
		if c := checkMap(st)["plugin-files"]; c.OK || !strings.Contains(c.Detail, "cannot be resolved") {
			t.Fatalf("plugin-files check = %+v", c)
		}
		code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
		if code != 1 || !strings.Contains(stderr, "cannot be resolved") {
			t.Fatalf("enable dangling symlink: code=%d stderr=%s", code, stderr)
		}
		if _, err := os.Lstat(missingTarget); !os.IsNotExist(err) {
			t.Fatalf("enable created dangling symlink target: %v", err)
		}
	})
}

func TestHermesFeatureStateSaveFailureRollsBackAndRetries(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission-based failure injection requires a non-root Unix user")
	}
	t.Run("new files rolled back and retry records ownership", func(t *testing.T) {
		env := newHermesTestEnv(t)
		env.writeConfig(t, hermesTestBaseline, 0o644)
		featuresDir := featureStateDir()
		if err := os.MkdirAll(featuresDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// The operation lock must already exist, or enable fails opening it,
		// before any plugin file is written.
		if err := os.WriteFile(filepath.Join(featuresDir, "hermes.lock"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(featuresDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(featuresDir, 0o700) })
		code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
		if code != 1 || !strings.Contains(stderr, "permission denied") || !strings.Contains(stderr, "hermes.json") {
			t.Fatalf("enable with unwritable state dir: code=%d stderr=%s", code, stderr)
		}
		names, err := hermesEmbeddedNames()
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if _, err := os.Stat(filepath.Join(env.pluginDir(), name)); !os.IsNotExist(err) {
				t.Fatalf("new plugin file %s was not rolled back: %v", name, err)
			}
		}
		raw, err := os.ReadFile(env.configPath)
		if err != nil || string(raw) != hermesTestBaseline {
			t.Fatalf("config changed on failed state save: err=%v\n%s", err, raw)
		}
		if err := os.Chmod(featuresDir, 0o700); err != nil {
			t.Fatal(err)
		}
		code, _, stderr = runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
		if code != 0 {
			t.Fatalf("retry after state dir restored failed: code=%d stderr=%s", code, stderr)
		}
		st, err := loadFeatureState("hermes")
		if err != nil || len(st.Files) != len(names) {
			t.Fatalf("retry did not record ownership: state=%+v err=%v", st, err)
		}
		code, _, stderr = runFeatureCLI("disable", "hermes")
		if code != 0 {
			t.Fatalf("disable after retry failed: code=%d stderr=%s", code, stderr)
		}
		for _, name := range names {
			if _, err := os.Stat(filepath.Join(env.pluginDir(), name)); !os.IsNotExist(err) {
				t.Fatalf("disable left managed plugin file %s: %v", name, err)
			}
		}
	})

	t.Run("owned upgrade files restored", func(t *testing.T) {
		env := newHermesTestEnv(t)
		env.writeConfig(t, hermesTestBaseline, 0o644)
		code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
		if code != 0 {
			t.Fatalf("initial enable failed: code=%d stderr=%s", code, stderr)
		}
		names, err := hermesEmbeddedNames()
		if err != nil {
			t.Fatal(err)
		}
		st, err := loadFeatureState("hermes")
		if err != nil {
			t.Fatal(err)
		}
		oldBytes := map[string][]byte{}
		for _, name := range names {
			path := filepath.Join(env.pluginDir(), name)
			old := []byte("old-plugin-" + name + "\n")
			if err := os.WriteFile(path, old, 0o644); err != nil {
				t.Fatal(err)
			}
			oldBytes[path] = old
			st.Files[path] = bytesSHA256(old)
		}
		if err := saveFeatureState("hermes", st); err != nil {
			t.Fatal(err)
		}
		featuresDir := featureStateDir()
		if err := os.Chmod(featuresDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(featuresDir, 0o700) })
		code, _, stderr = runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
		if code != 1 || !strings.Contains(stderr, "permission denied") {
			t.Fatalf("upgrade with unwritable state dir: code=%d stderr=%s", code, stderr)
		}
		for path, want := range oldBytes {
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("upgrade rollback did not restore %s: err=%v got=%q want=%q", path, err, got, want)
			}
		}
		if err := os.Chmod(featuresDir, 0o700); err != nil {
			t.Fatal(err)
		}
		code, _, stderr = runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
		if code != 0 {
			t.Fatalf("retry upgrade failed: code=%d stderr=%s", code, stderr)
		}
		for _, name := range names {
			want, err := hermesEmbeddedFile(name)
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(env.pluginDir(), name))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("retry did not upgrade %s: err=%v", name, err)
			}
		}
	})
}

func TestHermesFeatureSymlinkSafety(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink setup requires Unix semantics")
	}
	t.Run("enable refuses symlinked plugin file before writing", func(t *testing.T) {
		env := newHermesTestEnv(t)
		env.writeConfig(t, hermesTestBaseline, 0o644)
		if err := os.MkdirAll(env.pluginDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		names, err := hermesEmbeddedNames()
		if err != nil {
			t.Fatal(err)
		}
		linkedName := names[len(names)-1]
		sentinel := []byte("external sentinel\n")
		extTarget := filepath.Join(t.TempDir(), "external-"+linkedName)
		if err := os.WriteFile(extTarget, sentinel, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(extTarget, filepath.Join(env.pluginDir(), linkedName)); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
		if code != 1 || !strings.Contains(stderr, "traverses symlink") {
			t.Fatalf("enable symlinked file: code=%d stderr=%s", code, stderr)
		}
		got, err := os.ReadFile(extTarget)
		if err != nil || !bytes.Equal(got, sentinel) {
			t.Fatalf("external target changed: err=%v got=%q", err, got)
		}
		for _, name := range names {
			if name == linkedName {
				continue
			}
			if _, err := os.Stat(filepath.Join(env.pluginDir(), name)); !os.IsNotExist(err) {
				t.Fatalf("enable wrote %s before rejecting symlink: %v", name, err)
			}
		}
		if _, err := os.Stat(featureStatePath("hermes")); !os.IsNotExist(err) {
			t.Fatalf("state created on rejected symlink: %v", err)
		}
		raw, err := os.ReadFile(env.configPath)
		if err != nil || string(raw) != hermesTestBaseline {
			t.Fatalf("config changed on rejected symlink: err=%v\n%s", err, raw)
		}
	})

	t.Run("disable leaves plugin directory replaced by external symlink", func(t *testing.T) {
		env := newHermesTestEnv(t)
		env.writeConfig(t, hermesTestBaseline, 0o644)
		code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes")
		if code != 0 {
			t.Fatalf("enable failed: code=%d stderr=%s", code, stderr)
		}
		names, err := hermesEmbeddedNames()
		if err != nil {
			t.Fatal(err)
		}
		ext := t.TempDir()
		for _, name := range names {
			want, err := hermesEmbeddedFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ext, name), want, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.RemoveAll(env.pluginDir()); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ext, env.pluginDir()); err != nil {
			t.Fatal(err)
		}
		code, _, stderr = runFeatureCLI("disable", "hermes", "--json")
		if code != 0 || !strings.Contains(stderr, "left external plugin symlink") {
			t.Fatalf("disable symlink: code=%d stderr=%s", code, stderr)
		}
		if info, err := os.Lstat(env.pluginDir()); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("external plugin symlink was changed/removed: info=%v err=%v", info, err)
		}
		for _, name := range names {
			want, err := hermesEmbeddedFile(name)
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(ext, name))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("external plugin file %s was changed/removed: err=%v", name, err)
			}
		}
		raw, err := os.ReadFile(env.configPath)
		if err != nil || string(raw) != hermesTestBaseline {
			t.Fatalf("disable did not restore control baseline: err=%v\n%s", err, raw)
		}
	})
}

func TestFeatureCLISurface(t *testing.T) {
	code, stdout, _ := runFeatureCLI("--help")
	if code != 0 || !strings.Contains(stdout, "omaseal features enable <name>") || !strings.Contains(stdout, "hermes") || !strings.Contains(stdout, "tailscale-sync") {
		t.Fatalf("help output unexpected: code=%d\n%s", code, stdout)
	}
	code, stdout, _ = runFeatureCLI("enable", "--help")
	if code != 0 || !strings.Contains(stdout, "Usage: omaseal features enable <name>") {
		t.Fatalf("enable help unexpected: code=%d\n%s", code, stdout)
	}
	code, stdout, _ = runFeatureCLI("enable", "hermes", "--help")
	if code != 0 || !strings.Contains(stdout, "--env NAME=REF") {
		t.Fatalf("hermes help unexpected: code=%d\n%s", code, stdout)
	}
	code, stdout, _ = runFeatureCLI("enable", "tailscale-sync", "--help")
	if code != 0 || !strings.Contains(stdout, "--role primary|replica") {
		t.Fatalf("tailscale help unexpected: code=%d\n%s", code, stdout)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"unknown verb", []string{"bogus"}, "unknown command"},
		{"unknown feature status", []string{"status", "bogus"}, "unknown feature"},
		{"unknown feature enable", []string{"enable", "bogus"}, "unknown feature"},
		{"unknown feature disable", []string{"disable", "bogus"}, "unknown feature"},
		{"unknown hermes flag", []string{"enable", "hermes", "--bogus"}, "unknown flag"},
		{"unknown tailscale flag", []string{"enable", "tailscale-sync", "--bogus"}, "unknown flag"},
		{"extra list arg", []string{"list", "extra"}, "unexpected argument"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runFeatureCLI(tc.args...)
			if code != 1 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("code=%d stderr=%s, want substring %q", code, stderr, tc.want)
			}
		})
	}
	for _, verb := range []string{"enable", "disable"} {
		t.Run("missing feature name "+verb, func(t *testing.T) {
			code, stdout, stderr := runFeatureCLI(verb)
			if code != 1 || stdout != "" || !strings.Contains(stderr, "missing feature name") || !strings.Contains(stderr, "Usage: omaseal features "+verb) {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
		})
	}
	for _, verb := range []string{"enable", "disable"} {
		code, stdout, stderr := runFeatureCLI(verb, "--help")
		if code != 0 || stderr != "" || !strings.Contains(stdout, "Usage: omaseal features "+verb+" <name>") {
			t.Fatalf("%s --help unexpected: code=%d stdout=%q stderr=%q", verb, code, stdout, stderr)
		}
	}
	code, stdout, _ = runFeatureCLI("status", "--help")
	if code != 0 || !strings.Contains(stdout, "Usage: omaseal features status") {
		t.Fatalf("status help unexpected: code=%d\n%s", code, stdout)
	}
}

func TestFeatureSetupAndDoctorIntegration(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("HERMES_HOME", filepath.Join(home, ".hermes"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".state"))
	check := checkFeatures()
	if !check.optional || !check.ok {
		t.Fatalf("disabled optional features should not fail doctor: %+v", check)
	}
	if !strings.Contains(check.message, "hermes=disabled") || !strings.Contains(check.message, "tailscale-sync=disabled") {
		t.Fatalf("doctor features message = %q", check.message)
	}

	f, err := os.CreateTemp(t.TempDir(), "setup-stderr")
	if err != nil {
		t.Fatal(err)
	}
	oldStderr := os.Stderr
	os.Stderr = f
	func() {
		defer func() { os.Stderr = oldStderr }()
		printSetupFeatures()
	}()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{
		"=== Features ===",
		"hermes",
		"tailscale-sync",
		"omaseal features enable hermes --env ENV_VAR=service/account",
		"omaseal features enable tailscale-sync --role primary|replica",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("setup feature output missing %q:\n%s", want, text)
		}
	}
}

func TestFeatureEmbeddedAssetsMatchRepo(t *testing.T) {
	names, err := hermesEmbeddedNames()
	if err != nil {
		t.Fatal(err)
	}
	wantNames := []string{"__init__.py", "omaseal_source.py", "plugin.yaml"}
	if len(names) != len(wantNames) {
		t.Fatalf("embedded Hermes files = %v, want %v", names, wantNames)
	}
	for i, name := range wantNames {
		if names[i] != name {
			t.Fatalf("embedded Hermes files = %v, want %v", names, wantNames)
		}
		got, err := hermesEmbeddedFile(name)
		if err != nil {
			t.Fatalf("read embedded %s: %v", name, err)
		}
		want, err := os.ReadFile(filepath.Join("..", "integrations", "hermes", name))
		if err != nil {
			t.Fatalf("read repo integration %s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("embedded Hermes %s differs from integrations/hermes/%s", name, name)
		}
	}
	repoScript, err := os.ReadFile(filepath.Join("..", "contrib", "sync", "omaseal-sync"))
	if err != nil {
		t.Fatalf("read contrib/sync/omaseal-sync: %v", err)
	}
	if !bytes.Equal(tailscaleSyncScript, repoScript) {
		t.Fatal("embedded omaseal-sync differs from contrib/sync/omaseal-sync")
	}
}

func TestManagedRollbackKeepsLaterEdits(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	replaced := filepath.Join(dir, "replaced")
	created := filepath.Join(dir, "created")
	for _, p := range []string{replaced, created} {
		if err := os.WriteFile(p, []byte("user edit\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err := restoreManagedFileSnapshots([]managedFileSnapshot{
		{Path: replaced, Existed: true, Data: []byte("old\n"), Mode: 0o600, Installed: []byte("new\n")},
		{Path: created, Installed: []byte("new\n")},
	})
	if err == nil || !strings.Contains(err.Error(), "left in place") {
		t.Fatalf("restore error = %v", err)
	}
	for _, p := range []string{replaced, created} {
		if got, err := os.ReadFile(p); err != nil || string(got) != "user edit\n" {
			t.Fatalf("rollback touched %s: %q %v", p, got, err)
		}
	}
}

func TestHermesDisableLeavesSwappedHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink setup requires Unix semantics")
	}
	env := newHermesTestEnv(t)
	env.writeConfig(t, hermesTestBaseline, 0o644)
	if code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes"); code != 0 {
		t.Fatalf("enable: code=%d stderr=%s", code, stderr)
	}
	// Swap the Hermes home itself for a link to a tree with identical files.
	external := filepath.Join(t.TempDir(), "other-hermes")
	if err := os.Rename(env.hermesHome, external); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, env.hermesHome); err != nil {
		t.Fatal(err)
	}
	names, err := hermesEmbeddedNames()
	if err != nil {
		t.Fatal(err)
	}
	pluginDir := filepath.Join(external, "plugins", hermesPluginDirName)
	config, err := os.ReadFile(filepath.Join(external, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runFeatureCLI("disable", "hermes"); code != 1 || !strings.Contains(stderr, "nothing was changed") {
		t.Fatalf("disable: code=%d stderr=%s", code, stderr)
	}
	if got, err := os.ReadFile(filepath.Join(external, "config.yaml")); err != nil || !bytes.Equal(got, config) {
		t.Fatalf("disable edited the swapped config: %v\n%s", err, got)
	}
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(pluginDir, name)); err != nil {
			t.Errorf("disable removed %s through the swapped home: %v", name, err)
		}
	}
	// Neither a missing file nor a missing plugin directory is recreated there.
	if err := os.RemoveAll(filepath.Join(external, "plugins")); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "API_KEY=svc/acct", "--yes"); code != 1 || !strings.Contains(stderr, "refusing to write") {
		t.Fatalf("enable: code=%d stderr=%s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(external, "plugins")); !os.IsNotExist(err) {
		t.Fatalf("enable wrote into the swapped home: %v", err)
	}
}

func TestHermesYAMLRefusesShapesItWouldCorrupt(t *testing.T) {
	m := []hermesEnvMapping{{Name: "ON", Ref: "svc/acct"}}
	for _, body := range []string{"  model: x\n", "{model: x}\n", "model: x\n...\n", "a: 1\n---\nb: 2\n", "--- {a: 1}\n"} {
		if out, err := enableHermesYAML([]byte(body), m); err == nil {
			t.Errorf("accepted %q:\n%s", body, out)
		}
	}
	out, err := enableHermesYAML([]byte("---\nmodel: x\n"), m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"ON": "svc/acct"`) {
		t.Fatalf("boolean-like env name not quoted:\n%s", out)
	}
	view, err := parseHermesSecretView(out)
	if err != nil || view.Env["ON"] != "svc/acct" {
		t.Fatalf("quoted name did not read back: %v %v", view.Env, err)
	}
}
