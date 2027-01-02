package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHermesEditsKeepUsedAnchors(t *testing.T) {
	m := []hermesEnvMapping{{Name: "A", Ref: "s/new"}}
	enable := func(b []byte) ([]byte, error) { return enableHermesYAML(b, m) }
	const head = "plugins:\n  enabled:\n    - omaseal\nsecrets:\n  omaseal:\n"
	for name, c := range map[string]struct {
		edit func([]byte) ([]byte, error)
		body string
	}{
		"enabled replaced": {enable, head + "    enabled: &x true\nother: *x\n"},
		"mapping replaced": {enable, head + "    enabled: true\n    env:\n      A: &r s/old\nother: *r\n"},
		"block removed":    {disableHermesYAML, head + "    timeout_seconds: &t 15\nother: *t\n"},
		"flow alias":       {disableHermesYAML, head + "    timeout_seconds: &t 15\nother: {a: [*t]}\n"},
		// Still parses, but the alias would now mean the earlier value.
		"earlier anchor": {disableHermesYAML, "first: &t 1\n" + head + "    timeout_seconds: &t 15\nother: *t\n"},
	} {
		out, err := c.edit([]byte(c.body))
		if err == nil || !strings.Contains(err.Error(), "remove the &name") {
			t.Errorf("%s: err = %v\n%s", name, err, out)
		}
	}
	for name, body := range map[string]string{
		"text that only looks like anchors": head + "    timeout_seconds: 15 # &t\n    note: \"&q *q\"\nother: '*t &t' # *q\ntext: |\n  *t and *q\n",
		"unused anchor":                     head + "    timeout_seconds: &t 15\nother: 1\n",
		"alias used only inside":            head + "    a: &t 15\n    b: *t\nother: 1\n",
		"duplicate unrelated keys":          head + "    enabled: true\nmodel: a\nmodel: b\n",
	} {
		for verb, edit := range map[string]func([]byte) ([]byte, error){"enable": enable, "disable": disableHermesYAML} {
			if _, err := edit([]byte(body)); err != nil {
				t.Errorf("%s %s: %v", verb, name, err)
			}
		}
	}
}

func TestHermesAnchorRefusalWritesNothing(t *testing.T) {
	env := newHermesTestEnv(t)
	body := "secrets:\n  omaseal:\n    enabled: &x true\nother: *x\n"
	env.writeConfig(t, body, 0o600)
	code, _, stderr := runFeatureCLI("enable", "hermes", "--env", "A=s/a", "--yes")
	if code != 1 || !strings.Contains(stderr, "remove the &name") {
		t.Fatalf("enable: %d %s", code, stderr)
	}
	if got, _ := os.ReadFile(filepath.Join(env.hermesHome, "config.yaml")); string(got) != body {
		t.Fatalf("config changed:\n%s", got)
	}
	if _, err := os.Stat(hermesPluginPathAt(env.hermesHome)); !os.IsNotExist(err) {
		t.Fatalf("plugin written before the refusal: %v", err)
	}
}

func TestHermesMCPInstallKeepsUsedAnchors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "mcp_servers:\n  omaseal:\n    command: &c /old\nother: *c\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mergeHermesYAML(path, "/new"); err == nil || !strings.Contains(err.Error(), "remove the &name") {
		t.Fatalf("error = %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("config changed:\n%s", got)
	}
}
