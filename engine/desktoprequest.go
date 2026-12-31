package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

const requestLifetime = 90 * time.Second

var (
	askDesktop       = desktopConsent
	askVault         = desktopPassphrase
	sendHerdr        = notifyHerdr
	errRequestClosed = errors.New("unlock request closed; run omaseal agentunlock to retry")
)

func windowSummary(p AgentPolicy) string {
	return fmt.Sprintf("%s · %dh limit", workdayDuration(p), int(p.maxUnlockWindow()/time.Hour))
}

func promptRoute(p AgentPolicy) string {
	switch p.PromptRoute {
	case "desktop", "herdr":
		return p.PromptRoute
	}
	return "manual"
}

// The marker elects a presenter. Its existence or contents never grant access.
func requestPath() string { return filepath.Join(agentRuntimeDir(), "desktop.pending") }
func requestPending() bool {
	info, err := os.Lstat(requestPath())
	return err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) < requestLifetime
}

func sessionReady() bool {
	expiry, ok := readSessionExpiry()
	if !ok || !agentNow().Before(expiry) {
		return false
	}
	ns, native := currentStore.(*nativeStore)
	return !native || ns.sessionLive()
}

func interactiveUnlock(piped, terminal bool) error {
	if terminal {
		if _, native := currentStore.(*nativeStore); !native || piped || !stdinIsTTY() {
			return errors.New("--terminal requires a private interactive native-store terminal without --passphrase-stdin")
		}
		return UnlockAgent(false)
	}
	p, err := loadAgentPolicy()
	if err != nil {
		return err
	}
	if !piped && p.Mode == "ask" && promptRoute(p) != "manual" {
		if err := requestDesktop(p, true); err != nil {
			return err
		}
		fmt.Println("Shared agent session active.")
		return nil
	}
	return UnlockAgent(piped)
}

func retryLockedRead(err error) bool {
	if err == nil || codeFromError(err) != "locked" || stdinIsTTY() {
		return false
	}
	p, e := loadAgentPolicy()
	return e == nil && p.Mode == "ask" && promptRoute(p) != "manual" && requestDesktop(p, false) == nil
}

// Don't solicit a grant for an invalid or forbidden read. Recheck the
// manifest after user interaction because it may have changed while waiting.
func checkPromptedRead(op, service, account string) error {
	p, e := loadAgentPolicy()
	if e == nil && p.Mode == "ask" && promptRoute(p) != "manual" && !sessionReady() {
		m, err := loadManifestClosed()
		if err != nil {
			return err
		}
		if manifestDenies(m, service, account) {
			return newError("manifest_denied", "omaseal manifest", errors.New("manifest denies this read"))
		}
	}
	if err := checkPromptedOperation(op); err != nil {
		return err
	}
	return checkManifestPolicy(service, account)
}

func checkPromptedOperation(op string) error {
	if op != "get" && op != "resolve" {
		return CheckAgentOperation(op)
	}
	p, err := loadAgentPolicy()
	if err != nil || p.Mode != "ask" || promptRoute(p) == "manual" || runtimeDirUnreachable() {
		return CheckAgentOperation(op)
	}
	if !sessionReady() {
		if err := requestDesktop(p, false); err != nil {
			return newError("agent_unauthorized", "omaseal agentunlock", err)
		}
	}
	return CheckAgentOperation(op)
}

func requestDesktop(p AgentPolicy, explicit bool) error {
	if runtimeDirUnreachable() {
		return newSessionUnreachable(errRuntimeDirUnreachable)
	}
	ctx, cancel := context.WithTimeout(context.Background(), requestLifetime)
	defer cancel()
	// Only hold the existing gate for election and commit. A private terminal
	// can still complete the real unlock while a desktop dialog is visible.
	release, err := acquireUnlockGate(ctx, nil)
	if err != nil {
		return err
	}
	if sessionReady() {
		release()
		return nil
	}
	leader := !requestPending()
	if leader {
		if info, e := os.Lstat(requestPath() + ".declined"); !explicit && e == nil && time.Since(info.ModTime()) < 30*time.Second {
			release()
			return errRequestClosed
		}
		err = atomicWriteSharedFile(requestPath(), nil, 0600)
	}
	ticket, statErr := os.Lstat(requestPath())
	release()
	if err != nil || statErr != nil {
		return errors.Join(err, statErr)
	}
	active := func() bool {
		info, e := os.Lstat(requestPath())
		return e == nil && os.SameFile(ticket, info)
	}
	wait := func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !active() || sessionReady() {
					cancel()
					return
				}
			}
		}
	}
	if !leader {
		wait()
		if sessionReady() {
			return nil
		}
		return errRequestClosed
	}
	done := make(chan struct{})
	go func() { defer close(done); wait() }()
	defer func() { cancel(); <-done }()
	defer func() {
		// The original request may already be cancelled. Serialize the
		// identity check and unlink with election of its successor.
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		unlock, e := acquireUnlockGate(cleanup, nil)
		if e != nil {
			WriteLog("desktop: request cleanup deferred to expiry")
			return
		}
		defer unlock()
		if active() {
			if !sessionReady() {
				if e := atomicWriteSharedFile(requestPath()+".declined", nil, 0600); e != nil {
					WriteLog("desktop: cooldown unavailable")
				}
			}
			if e := removeIfExists(requestPath()); e != nil {
				WriteLog("desktop: request cleanup failed")
			}
		}
	}()
	WriteLog("desktop: shared session requested")
	var notice <-chan error
	if promptRoute(p) == "herdr" {
		notices, stop := context.WithCancel(ctx)
		doneNotice := make(chan error, 1)
		notice = doneNotice
		go func() {
			defer close(doneNotice)
			err := deliverHerdr(notices, sendHerdr, func() bool { return active() && !sessionReady() }, 10*time.Second)
			if err != nil && notices.Err() == nil {
				WriteLog("desktop: Herdr notification not shown")
			}
			doneNotice <- err
		}()
		defer func() { stop(); <-doneNotice }()
	}
	if e := askDesktop(ctx, p, false); e != nil {
		if notice != nil && errors.Is(e, errNoGUIPrompter) {
			if err := <-notice; err == nil {
				<-ctx.Done()
			} else if ctx.Err() == nil {
				e = errors.Join(e, err)
			}
		}
		if sessionReady() {
			return nil
		}
		WriteLog("desktop: request closed")
		return e
	}
	ns, native := currentStore.(*nativeStore)
	var seed func(time.Time) error
	if native {
		pass, e := askVault(ctx)
		if sessionReady() {
			return nil
		}
		if e != nil {
			return e
		}
		if pass == "" {
			return errRequestClosed
		}
		id, e := ns.unwrapIdentityPass(pass)
		if e != nil {
			return e
		}
		seed = func(until time.Time) error { ns.identity.Store(id); return ns.seedSession(until) }
	} else {
		if e := requirePresenceStrict(ctx, "unlock shared OmaSeal session", "use the desktop"); e != nil {
			return e
		}
		if e := unlockDesktopKeyring(ctx); e != nil {
			return e
		}
	}
	release, err = acquireUnlockGate(ctx, nil)
	if err != nil {
		if sessionReady() {
			return nil
		}
		return err
	}
	defer release()
	if sessionReady() {
		return nil
	}
	live, e := loadAgentPolicy()
	if e != nil || live.Mode != "ask" || !reflect.DeepEqual(live, p) || !active() || ctx.Err() != nil {
		return errRequestClosed
	}
	expiry := unlockExpiryAt(agentNow())
	if native {
		if e := seed(expiry); e != nil {
			return errors.Join(e, ns.clearNativeSession())
		}
	}
	if e := writeSessionExpiry(expiry); e != nil {
		return errors.Join(e, clearAgentSession())
	}
	if !active() {
		return errors.Join(errRequestClosed, clearAgentSession())
	}
	WriteLog("desktop: shared session approved")
	return nil
}
