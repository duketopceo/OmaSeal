//go:build darwin

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// macOS lock watch: the OS lock edge comes from the sibling
// omaseal-presence helper running in --watch mode, which prints one
// lowercase event word per line on stdout:
//
//	lock    — com.apple.screenIsLocked
//	unlock  — com.apple.screenIsUnlocked (log only; nothing to relock)
//	sleep   — IOKit system-will-sleep notification
//
// The helper already owns the trusted-binary contract: discovery and
// safety checks go through findPresenceHelper (sibling binary, then app
// bundles; owner/mode verified). Helper death or missing binary fails the
// watch — a supervisor restarts it or reports the platform (R4).
func watchLockEvents(ctx context.Context, onLock func(kind lockKind, reason string)) error {
	path := watchFindHelperFunc()
	if path == "" {
		return fmt.Errorf("%w: omaseal-presence helper not found or unsafe", errLockwatchUnavailable)
	}
	out, ackIn, wait, err := watchHelperRunFunc(ctx, path)
	if err != nil {
		return fmt.Errorf("watch helper start: %w", err)
	}
	lines := make(chan string, 4)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	for {
		select {
		case <-ctx.Done():
			// CommandContext kills the helper, but the kill alone doesn't
			// reap it — Wait performs the reap and lets the scanner hit EOF.
			_ = wait()
			return nil
		case line, ok := <-lines:
			if !ok {
				// stdout closed — the helper is gone. Surface its exit
				// so a supervisor sees a real failure, not silence. Exit 2
				// is the helper's own "no mechanism" signal — preserve it
				// so supervisors settle instead of restart-looping.
				if werr := wait(); werr != nil {
					var ee *exec.ExitError
					if errors.As(werr, &ee) && ee.ExitCode() == 2 {
						return fmt.Errorf("%w: watch helper reports no mechanism (%v)", errLockwatchUnavailable, werr)
					}
					return fmt.Errorf("watch helper exited: %w", werr)
				}
				return fmt.Errorf("watch helper exited cleanly")
			}
			switch strings.TrimSpace(line) {
			case "lock":
				onLock(lockKindScreen, "screen lock")
			case "sleep":
				onLock(lockKindSleep, "sleep")
				// The helper holds the sleep ack until we confirm the
				// wipe — write the ack byte so it can let the kernel
				// proceed. Nil-safe: stub runners provide no stdin.
				if ackIn != nil {
					_, _ = ackIn.Write([]byte("ack\n"))
				}
			case "unlock":
				WriteLog("lockwatch: screen unlocked")
			default:
				WriteLog("lockwatch: helper emitted unknown line %q", line)
			}
		}
	}
}

// watchFindHelperFunc resolves the trusted helper path — a seam so tests
// control availability without a signed helper on disk.
var watchFindHelperFunc = findPresenceHelper

// watchHelperRunFunc spawns `omaseal-presence --watch` and returns its
// stdout, a stdin writer (the sleep-wipe ack channel), and the Wait
// handle — a seam so tests feed scripted events without a signed helper.
var watchHelperRunFunc = func(ctx context.Context, path string) (io.ReadCloser, io.Writer, func() error, error) {
	cmd := exec.CommandContext(ctx, path, "--watch")
	cmd.Stderr = nil
	// Same trust posture as the single-shot presence check: the helper
	// runs on the allowlisted env, not the full process environment.
	cmd.Env = presenceHelperEnv()
	// Bound Wait if a descendant ever holds the pipe open past ctx kill —
	// the same exposure guiprompt's dialAssuan covers with WaitDelay.
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, err
	}
	return out, in, cmd.Wait, nil
}
