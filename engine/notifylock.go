package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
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
// ($XDG_STATE_HOME/omaseal/notify-lock.json), surviving CLI exit; the
// timestamp updates only on a successful run so a failed ping retries
// sooner. No locking: a rare same-second collision just means one extra
// notification.

const (
	defaultNotifyCooldownMinutes = 15
	notifyCmdTimeout             = 5 * time.Second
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

// notifyRunFunc runs the command — a seam so tests observe the fire
// without spawning shells.
var notifyRunFunc = func(ctx context.Context, cmd string) error {
	return exec.CommandContext(ctx, "sh", "-c", cmd).Run()
}

// maybeNotifyLocked fires the configured notify command for locked-class
// codes. Called from newError so every locked surface — CLI, MCP, IPC —
// inherits the ping automatically. Fast path: non-locked codes return
// before config is even loaded.
func maybeNotifyLocked(code string) {
	if code != "locked" && code != "agent_locked" {
		return
	}
	cfg, err := loadConfig()
	if err != nil || cfg.NotifyLockedCmd == "" {
		return
	}
	cooldown := cfg.NotifyCooldownMinutes
	if cooldown <= 0 {
		cooldown = defaultNotifyCooldownMinutes
	}
	if path := notifyLockStatePath(); path != "" && notifyDebounced(path, cooldown) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), notifyCmdTimeout)
	err = notifyRunFunc(ctx, cfg.NotifyLockedCmd)
	cancel()
	if err != nil {
		WriteLog("notify: locked-cmd failed: %v", err)
		return
	}
	WriteLog("notify: locked-cmd fired")
	path := notifyLockStatePath()
	if path == "" {
		return
	}
	data, err := json.Marshal(notifyLockState{LastFired: time.Now().Unix()})
	if err != nil {
		return
	}
	if err := writeFileMode(path, data, 0600); err != nil {
		WriteLog("notify: state write failed: %v", err)
	}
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
	return time.Since(time.Unix(st.LastFired, 0)) < time.Duration(cooldownMinutes)*time.Minute
}
