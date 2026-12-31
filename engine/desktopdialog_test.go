package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDesktopOmarchyPinentry(t *testing.T) {
	t.Setenv("OMASEAL_GUI_PROMPT", "")
	t.Setenv("WAYLAND_DISPLAY", "test-display")
	stub, log := pinentryStub(t, "qt", "exit 2")
	oldP, oldZ := pinentryCandidatePaths, zenityCandidatePaths
	t.Cleanup(func() { pinentryCandidatePaths, zenityCandidatePaths = oldP, oldZ })
	pinentryCandidatePaths = func() []string { return []string{stub} }
	zenityCandidatePaths = func() []string { return nil }
	if err := desktopConsentFor(t.Context(), "linux", AgentPolicy{Mode: "ask", SessionMinutes: 960}, true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(got), "CONFIRM") || !strings.Contains(string(got), "Preview only") || strings.Contains(string(got), "GETPIN") {
		t.Fatalf("incorrect preview: %v", err)
	}
	t.Setenv("OMASEAL_GUI_PROMPT", "off")
	if !errors.Is(desktopConsentFor(t.Context(), "linux", AgentPolicy{Mode: "ask"}, true), errGUIDisabled) {
		t.Fatal("ignored disabled GUI")
	}
}

func TestDesktopDialogScope(t *testing.T) {
	now := time.Date(2026, 12, 30, 16, 30, 0, 0, time.UTC)
	p := AgentPolicy{Mode: "ask", SessionMinutes: 960, MaxUnlockHours: 4, PrimaryAgent: "do-not-display"}
	_, body, _ := desktopQuestion(p, now, false)
	if !strings.Contains(body, "20:30 UTC") || strings.Contains(body, "Idle") || !strings.Contains(body, "Other agents") {
		t.Fatal(body)
	}
	p.SessionMinutes = 30
	p.KeepAlive = true
	_, body, _ = desktopQuestion(p, now, true)
	if !strings.Contains(body, "20:30 UTC") || !strings.Contains(body, "30 minutes") || !strings.Contains(body, "No access") || strings.Contains(body, "authentication") {
		t.Fatal(body)
	}
	t.Setenv("ARBITRARY_SECRET", "do-not-display")
	for platform, guard := range map[string]string{"darwin": `default button "Deny" cancel button "Deny"`, "linux": "--default-cancel", "windows": "Button2"} {
		cmd := consentCommand(t.Context(), platform, p, now, false)
		args := strings.Join(cmd.Args, " ")
		if !strings.Contains(args, guard) || strings.Contains(args+strings.Join(cmd.Env, " "), "do-not-display") {
			t.Errorf("unsafe %s prompt", platform)
		}
	}
}

func TestDesktopDialogDisabled(t *testing.T) {
	t.Setenv("OMASEAL_GUI_PROMPT", "off")
	if err := desktopConsent(t.Context(), AgentPolicy{Mode: "lock"}, false); !errors.Is(err, errPromptCancelled) {
		t.Fatal(err)
	}
	if err := desktopConsent(t.Context(), defaultAgentPolicy(), true); !errors.Is(err, errGUIDisabled) {
		t.Fatal(err)
	}
	if s, err := desktopPassphrase(t.Context()); s != "" || !errors.Is(err, errGUIDisabled) {
		t.Fatal("disabled passphrase prompt did not fail closed")
	}
}

func TestDesktopDialogResult(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX helper")
	}
	for _, tc := range []struct {
		code, want string
		err        error
	}{
		{"0", "  keep spaces  ", nil},
		{"1", "", errPromptCancelled},
	} {
		path := writeStub(t, "helper", "#!/bin/sh\necho '  keep spaces  '\necho private >&2\nexit "+tc.code+"\n")
		got, err := runDesktopDialog(t.Context(), desktopCommand(t.Context(), path))
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Fatal("wrong output or failure status")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := runDesktopDialog(ctx, desktopCommand(ctx, "/usr/bin/true")); got != "" || !errors.Is(err, errPromptCancelled) {
		t.Fatal("cancelled context accepted")
	}
}

func TestDesktopDialogScriptsCompile(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("AppleScript compiler")
	}
	for _, script := range []string{macConsent, macPassphrase} {
		out, err := exec.CommandContext(t.Context(), "/usr/bin/osacompile", "-o", filepath.Join(t.TempDir(), "dialog.scpt"), "-e", script).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
}

func TestHerdrNoForegroundIsNotDelivery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX helper")
	}
	path := writeStub(t, "herdr", `#!/bin/sh
echo '{"id":1,"result":{"type":"notification_show","shown":false,"reason":"no_foreground_client"}}'
`)
	if err := sendHerdrNotice(t.Context(), path, true); err == nil || !strings.Contains(err.Error(), "foreground") {
		t.Fatalf("missed toast counted as delivery: %v", err)
	}
}

func TestDesktopDialogHerdr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX helper")
	}
	for _, preview := range []bool{false, true} {
		body := "Review on desktop or use omaseal agentunlock --terminal in a private shell on this host."
		if preview {
			body = "Preview only. No access was requested."
		}
		path := writeStub(t, "herdr", "#!/bin/sh\n[ \"$*\" = 'notification show OmaSeal --body "+body+" --sound request' ] || exit 1\n"+`echo '{"result":{"type":"notification_show","shown":true,"reason":"shown"}}'`)
		if err := sendHerdrNotice(t.Context(), trustedHerdr(path), preview); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0777); err != nil {
			t.Fatal(err)
		}
		if trustedHerdr(path) != "" {
			t.Fatal("writable helper accepted")
		}
	}
	path := writeStub(t, "herdr", "#!/bin/sh\necho private >&2\nexit 1\n")
	if err := sendHerdrNotice(t.Context(), path, false); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("unsafe Herdr failure")
	}
}
