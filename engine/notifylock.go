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
// dir — the same XDG fallback chain the log and session paths use.
func notifyLockStatePath() string {
	base := svcXDGDir("XDG_STATE_HOME", ".local", "state")
	if base == "" {
		return ""
	}
	return filepath.Join(base, "omaseal", "notify-lock.json")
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
	path := notifyLockStatePath()
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			var st notifyLockState
			if json.Unmarshal(data, &st) == nil && st.LastFired > 0 &&
				time.Since(time.Unix(st.LastFired, 0)) < time.Duration(cooldown)*time.Minute {
				return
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
	if path == "" {
		return
	}
	data, err := json.Marshal(notifyLockState{LastFired: time.Now().Unix()})
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		WriteLog("notify: state dir failed: %v", err)
		return
	}
	if err := writeFileMode(path, data, 0600); err != nil {
		WriteLog("notify: state write failed: %v", err)
	}
}
