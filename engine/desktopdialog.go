package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	desktopOSA        = "/usr/bin/osascript"
	desktopPowerShell = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	macConsent        = `on run argv
	activate
	set choice to display dialog (item 2 of argv) with title (item 1 of argv) buttons {"Deny", (item 3 of argv)} default button "Deny" cancel button "Deny" with icon caution
	if button returned of choice is (item 3 of argv) then return "continue"
end run`
	macPassphrase = `activate
set answer to display dialog "Enter your OmaSeal store passphrase." with title "OmaSeal" default answer "" with hidden answer buttons {"Cancel", "Unlock"} default button "Unlock" cancel button "Cancel"
return text returned of answer`
	windowsConsent = `$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
$choice = [System.Windows.Forms.MessageBox]::Show($env:OMASEAL_BODY,$env:OMASEAL_TITLE,'YesNoCancel','Warning','Button2')
if ($choice -eq 'Yes') { [Console]::Write('continue') }`
	windowsPassphrase = `$ErrorActionPreference='Stop'
Add-Type -AssemblyName PresentationFramework
$window = [Windows.Markup.XamlReader]::Parse('<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="OmaSeal" WindowStartupLocation="CenterScreen" SizeToContent="WidthAndHeight" ResizeMode="NoResize">
<StackPanel Margin="24" Width="320">
  <Label Target="{Binding ElementName=Secret}">Enter your OmaSeal store passphrase.</Label>
  <PasswordBox Name="Secret" Padding="6" Margin="0,4,0,16"/>
  <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
    <Button IsCancel="True" Padding="14,6">Cancel</Button>
    <Button Name="Unlock" IsDefault="True" Padding="14,6" Margin="8,0,0,0">Unlock</Button>
  </StackPanel>
</StackPanel></Window>')
$secret = $window.FindName('Secret')
$window.FindName('Unlock').Add_Click({ $window.DialogResult = $true })
$window.Add_ContentRendered({ $null = $secret.Focus() })
if ($window.ShowDialog()) {
  [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
  [Console]::Write($secret.Password)
}`
)

// Do not pass the requesting shell's credentials, PATH or loader overrides
// to helpers. The desktop session and Herdr socket still need to be reachable.
func desktopCommand(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = filepath.Dir(path)
	cmd.Env = []string{}
	for _, key := range []string{"HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "HERDR_SOCKET", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	if runtime.GOOS == "windows" {
		cmd.Env = append(cmd.Env, `SystemRoot=C:\Windows`, `PATH=C:\Windows\System32`)
	}
	cmd.WaitDelay = time.Second
	return cmd
}

func desktopQuestion(p AgentPolicy, now time.Time, preview bool) (title, body, action string) {
	title, action = "OmaSeal", "Continue"
	window := min(p.sessionWindow(), p.maxUnlockWindow())
	idle := ""
	if p.KeepAlive && window < p.maxUnlockWindow() {
		idle = fmt.Sprintf("Idle timeout: %d minutes\n", int(window/time.Minute))
		window = p.maxUnlockWindow()
	}
	body = "Start a shared agent session?\n\nRequester: Unverified\nOther agents can also use this session to read or change secrets.\n\n" +
		idle + "Latest end if unlocked now: " + now.Add(window).Format("Mon Jan 2, 15:04 MST") +
		"\n\nContinue to authentication?"
	if preview {
		title, action = "OmaSeal | Preview", "Finish preview"
		body = "Preview only. No access will be granted.\n\n" + strings.TrimSuffix(body, "Continue to authentication?") + "Finish preview?"
	}
	return
}

func desktopPowerShellCommand(ctx context.Context, script string) *exec.Cmd {
	return desktopCommand(ctx, desktopPowerShell, "-NoLogo", "-NoProfile", "-NonInteractive", "-STA", "-WindowStyle", "Hidden", "-Command", script)
}

func consentCommand(ctx context.Context, platform string, p AgentPolicy, now time.Time, preview bool) *exec.Cmd {
	title, body, action := desktopQuestion(p, now, preview)
	switch platform {
	case "darwin":
		return desktopCommand(ctx, desktopOSA, "-e", macConsent, title, body, action)
	case "linux":
		return desktopCommand(ctx, "/usr/bin/zenity", "--question", "--default-cancel", "--no-markup", "--title="+title, "--text="+body, "--ok-label="+action, "--cancel-label=Deny")
	case "windows":
		cmd := desktopPowerShellCommand(ctx, windowsConsent)
		cmd.Env = append(cmd.Env, "OMASEAL_BODY="+body, "OMASEAL_TITLE="+title)
		return cmd
	}
	return nil
}

// Consent only authorizes the next authentication step. A preview must stop here.
func desktopConsent(ctx context.Context, p AgentPolicy, preview bool) error {
	return desktopConsentFor(ctx, runtime.GOOS, p, preview)
}

func desktopConsentFor(ctx context.Context, platform string, p AgentPolicy, preview bool) error {
	if !preview && p.Mode != "ask" {
		return errPromptCancelled
	}
	if strings.EqualFold(os.Getenv("OMASEAL_GUI_PROMPT"), "off") {
		return errGUIDisabled
	}
	if platform == "linux" && !graphicalSession() {
		return errNoGUIPrompter
	}
	ctx, cancel := context.WithTimeout(ctx, guiPromptTimeout)
	defer cancel()
	if platform == "linux" {
		order, err := guiPrompterOrder()
		if err != nil {
			return err
		}
		if len(order) == 0 {
			return errGUIDisabled
		}
		if order[0] == "pinentry" && (len(order) == 1 || len(zenityCandidatePaths()) == 0) {
			title, body, _ := desktopQuestion(p, agentNow().Local(), preview)
			return (&pinentryPrompter{}).confirm(ctx, title, body)
		}
	}
	cmd := consentCommand(ctx, platform, p, agentNow().Local(), preview)
	if cmd == nil {
		return errNoGUIPrompter
	}
	out, err := runDesktopDialog(ctx, cmd)
	if err != nil {
		return err
	}
	// Zenity reports the selected button via exit status, not stdout.
	if platform != "linux" && out != "continue" {
		return errPromptCancelled
	}
	return nil
}

func runDesktopDialog(ctx context.Context, cmd *exec.Cmd) (string, error) {
	var out bytes.Buffer
	cmd.Stdout = &out
	defer func() { clear(out.Bytes()) }()
	err := cmd.Run()
	if ctx.Err() != nil || cmd.ProcessState != nil && !cmd.ProcessState.Success() {
		return "", errPromptCancelled
	}
	if err != nil {
		return "", errNoGUIPrompter
	}
	return strings.TrimSuffix(out.String(), "\n"), nil
}

func desktopPassphrase(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, guiPromptTimeout)
	defer cancel()
	if strings.EqualFold(os.Getenv("OMASEAL_GUI_PROMPT"), "off") {
		return "", errGUIDisabled
	}
	var secret string
	var err error
	switch runtime.GOOS {
	case "darwin":
		secret, err = runDesktopDialog(ctx, desktopCommand(ctx, desktopOSA, "-e", macPassphrase))
	case "windows":
		secret, err = runDesktopDialog(ctx, desktopPowerShellCommand(ctx, windowsPassphrase))
	case "linux":
		if !graphicalSession() {
			return "", errNoGUIPrompter
		}
		secret, err = nativePromptGUI(ctx, "OmaSeal store passphrase")
	default:
		return "", errNoGUIPrompter
	}
	if ctx.Err() != nil || errors.Is(err, errPromptCancelled) || err == nil && secret == "" {
		return "", errPromptCancelled
	}
	if err != nil {
		return "", errNoGUIPrompter
	}
	return secret, nil
}

func herdrPath() string {
	paths := []string{"/usr/bin/herdr", "/usr/local/bin/herdr", "/opt/homebrew/bin/herdr"}
	if runtime.GOOS == "windows" {
		paths = []string{`C:\Program Files\Herdr\herdr.exe`}
	} else if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		paths = append(paths, filepath.Join(home, ".local", "bin", "herdr"))
	}
	for _, path := range paths {
		if resolved := trustedHerdr(path); resolved != "" {
			return resolved
		}
	}
	return ""
}

func trustedHerdr(path string) string {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !filepath.IsAbs(resolved) {
		return ""
	}
	st, err := os.Lstat(resolved)
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(resolved, path) {
			return ""
		}
	} else if st.Mode().Perm()&0100 == 0 || st.Mode().Perm()&0022 != 0 || !(ownerIs(st, os.Getuid()) || ownerIs(st, 0)) {
		return ""
	}
	return resolved
}

// A displayed notification is not consent.
func notifyHerdr(ctx context.Context) error {
	return sendHerdrNotice(ctx, herdrPath(), false)
}

func previewHerdr(ctx context.Context) error {
	return sendHerdrNotice(ctx, herdrPath(), true)
}

func sendHerdrNotice(ctx context.Context, path string, preview bool) error {
	if path == "" {
		return errors.New("no trusted Herdr installation found")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	body := "Review on desktop or use omaseal agentunlock --terminal in a private shell on this host."
	if preview {
		body = "Preview only. No access was requested."
	}
	cmd := desktopCommand(ctx, path, "notification", "show", "OmaSeal", "--body", body, "--sound", "request")
	if dir := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(dir) {
		cmd.Env = append(cmd.Env, "XDG_CONFIG_HOME="+dir)
	}
	out, err := cmd.Output()
	if err != nil || ctx.Err() != nil {
		return errors.New("cannot deliver Herdr notification")
	}
	return herdrReceipt(out)
}
