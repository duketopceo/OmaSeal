package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/duketopceo/OmaSeal/engine/ui"
)

type omasealError struct {
	code string
	help string
	err  error
}

func (e *omasealError) Error() string {
	return e.err.Error()
}

func (e *omasealError) Unwrap() error {
	return e.err
}

func newError(code, help string, err error) error {
	return &omasealError{code: code, help: help, err: err}
}

func codeFromError(err error) string {
	var oerr *omasealError
	if errors.As(err, &oerr) {
		return oerr.code
	}
	return "unknown_error"
}

func helpFromError(err error) string {
	var oerr *omasealError
	if errors.As(err, &oerr) {
		return oerr.help
	}
	return "omaseal doctor"
}

func printError(prefix string, err error) {
	code := "unknown_error"
	help := "omaseal doctor"
	var oerr *omasealError
	if errors.As(err, &oerr) {
		code = oerr.code
		help = oerr.help
	}
	if ui.Fancy(os.Stderr) {
		ui.Fail(prefix + err.Error())
		ui.Hint(fmt.Sprintf("code: %s · try: %s", code, help))
		return
	}
	fmt.Fprintf(os.Stderr, "error: %s (code: %s, help: %s)\n", prefix+err.Error(), code, help)
}

// unlockOutcomeError maps a coordinator outcome to its typed error.
//
// The codes are unlock_declined, unlock_timeout, unlock_unavailable and
// unlock_pending. The message and help are written for the agent and never
// contain a shell command (R5, R14); remaining is the cooldown left for
// declined/timeout and the prompt time left for pending.
func unlockOutcomeError(code string, remaining time.Duration) error {
	secs := int((remaining + time.Second - 1) / time.Second)
	var msg, help string
	switch code {
	case unlockDeclined:
		msg = "The owner declined the unlock request; " + retryClause(secs) + " or continue without the secret."
		help = "do not retry until the cooldown ends"
	case unlockTimeout:
		msg = "The unlock request timed out with no answer from the owner; " + retryClause(secs) + " or continue without the secret."
		help = "do not retry until the cooldown ends"
	case unlockPending:
		msg = "The unlock request is still open on the owner's screen; call again to keep waiting"
		if secs > 0 {
			msg += fmt.Sprintf(" (about %ds left)", secs)
		}
		msg += "."
		help = "call this tool again to join the open request"
	default:
		code = unlockUnavailable
		msg = "OmaSeal cannot show an unlock prompt right now (no graphical session, or the screen is locked); continue without the secret."
		help = "continue without the secret"
	}
	return newError(code, help, errors.New(msg))
}

func retryClause(secs int) string {
	if secs > 0 {
		return fmt.Sprintf("try again in %ds", secs)
	}
	return "try again later"
}
