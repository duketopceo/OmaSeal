package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Locked-hit notify (U3): when the engine reports a locked vault — code
// "locked" (native store session down) or "agent_locked" (policy lock) —
// an operator who isn't watching the terminal needs a ping, not a silent
// failure. config.json's notify_locked_cmd is that ping: a user-supplied
// shell command (ntfy publish, webhook POST, anything) run once per
// cooldown window via sh -c, bounded by notifyCmdTimeout.
//
// Two hard rules:
//
//	The hook is best-effort and invisible — a notify failure is logged
//	and swallowed; the caller's original locked error always returns
//	unchanged.
//	The command is plaintext config, never a secret reference. The
//	store is locked when this fires, so nothing in the vault is
//	reachable anyway.
//
// Debounce is a timestamp file under the state dir
// ($XDG_STATE_HOME/omaseal/notify-lock.json), surviving CLI exit. It's
// stamped before the command runs so the window covers the command's own
// execution — a slow or self-notifying command can't re-fire mid-flight.
// No locking: a rare same-second collision just means one extra
// notification.

const (
	defaultNotifyCooldownMinutes = 15
	// ~1 year — beyond that, Duration conversion can overflow and the
	// "debounce" silently becomes fire-every-hit.
	maxNotifyCooldownMinutes = 24 * 60 * 365
	notifyCmdTimeout         = 5 * time.Second
)

// notifyLockStatePath resolves the debounce file under the omaseal state
// dir — ensureLogDir owns the XDG fallback + mkdir (0700) already.
func notifyLockStatePath() string {
	dir, err := ensureLogDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "notify-lock.json")
}

type notifyLockState struct {
	LastFired int64 `json:"last_fired"`
}

// OMASEAL_NOTIFY_INFLIGHT blocks recursion: the notify command's own
// environment carries it, so an omaseal call inside the command that hits
// a locked error exits this hook early instead of fanning a notify storm.
const notifyInflightEnv = "OMASEAL_NOTIFY_INFLIGHT"

// notifyRunFunc runs the command — a seam so tests observe the fire
// without spawning shells. /bin/sh is pinned (not PATH-resolved) and the
// env is a minimal allowlist, matching presenceHelperEnv's posture — the
// hook fires inside daemon/MCP request paths whose ambient env is not
// ours to hand a shell.
var notifyRunFunc = func(ctx context.Context, cmd string) error {
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	c.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + os.Getenv("HOME"),
		notifyInflightEnv + "=1",
	}
	// Kill the whole group on timeout — the default CommandContext kill
	// reaches only the shell, and grandchildren (backgrounded jobs,
	// pipelines) would outlive the bound.
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error {
		return syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	}
	return c.Run()
}

// maybeNotifyLocked fires the configured notify command for locked-class
// codes. Called from newError so every locked surface — CLI, MCP, IPC —
// inherits the ping automatically. Fast path: non-locked codes return
// before config is even loaded.
func maybeNotifyLocked(code string) {
	if code != "locked" && code != "agent_locked" {
		return
	}
	if os.Getenv(notifyInflightEnv) != "" {
		return
	}
	cfg, err := loadConfig()
	if err != nil || cfg.NotifyLockedCmd == "" {
		return
	}
	cooldown := cfg.NotifyCooldownMinutes
	if cooldown <= 0 {
		cooldown = defaultNotifyCooldownMinutes
	} else if cooldown > maxNotifyCooldownMinutes {
		cooldown = maxNotifyCooldownMinutes
	}
	path := notifyLockStatePath()
	if path != "" && notifyDebounced(path, cooldown) {
		return
	}
	// Stamp before exec: the debounce window covers the command's own
	// run, so a slow or self-notifying command can't re-fire mid-flight.
	if path != "" {
		if data, err := json.Marshal(notifyLockState{LastFired: time.Now().Unix()}); err == nil {
			if err := writeFileMode(path, data, 0600); err != nil {
				WriteLog("notify: state write failed: %v", err)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), notifyCmdTimeout)
	err = notifyRunFunc(ctx, cfg.NotifyLockedCmd)
	cancel()
	if err != nil {
		WriteLog("notify: locked-cmd failed: %v", err)
		return
	}
	WriteLog("notify: locked-cmd fired")
}

// notifyDebounced reports whether the state file records a fire inside
// the cooldown window. Unreadable or corrupt state fails open — the
// notify still fires.
func notifyDebounced(path string, cooldownMinutes int) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var st notifyLockState
	if json.Unmarshal(data, &st) != nil || st.LastFired <= 0 {
		return false
	}
	// A timestamp in the future (clock skew, hand edit) would suppress
	// every ping until wall time catches up — treat as expired.
	if st.LastFired > time.Now().Unix() {
		return false
	}
	return time.Since(time.Unix(st.LastFired, 0)) < time.Duration(cooldownMinutes)*time.Minute
}
