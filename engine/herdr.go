package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/duketopceo/OmaSeal/engine/ui"
)

var (
	errHerdrBackground = errors.New("no foreground Herdr client; focus this host's Herdr session and retry")
	errHerdrBusy       = errors.New("busy Herdr client; try again shortly")
	errHerdrLimited    = errors.New("rate limited by Herdr; try again later")
	errHerdrDisabled   = errors.New("notifications are disabled in Herdr")
	errHerdrReceipt    = errors.New("unrecognized Herdr notification receipt")
)

// Herdr returns exit code zero even when the server suppresses a toast.
func herdrReceipt(data []byte) error {
	var response struct {
		Result struct {
			Type, Reason string
			Shown        *bool
		}
		Error json.RawMessage
	}
	if json.Unmarshal(data, &response) != nil || (len(response.Error) > 0 && string(response.Error) != "null") {
		return errHerdrReceipt
	}
	r := response.Result
	if r.Type != "notification_show" || r.Shown == nil {
		return errHerdrReceipt
	}
	if *r.Shown {
		if r.Reason == "shown" {
			return nil
		}
		return errHerdrReceipt
	}
	switch r.Reason {
	case "no_foreground_client":
		return errHerdrBackground
	case "busy":
		return errHerdrBusy
	case "rate_limited":
		return errHerdrLimited
	case "disabled":
		return errHerdrDisabled
	default:
		return errHerdrReceipt
	}
}

// Only retry explicit non-delivery. An unknown result may already have shown.
func deliverHerdr(ctx context.Context, send func(context.Context) error, active func() bool, interval time.Duration) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !active() {
			return errRequestClosed
		}
		err := send(ctx)
		if !errors.Is(err, errHerdrBackground) && !errors.Is(err, errHerdrBusy) && !errors.Is(err, errHerdrLimited) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

func runHerdr(ctx context.Context, args []string, w io.Writer) error {
	const usage = "usage: omaseal herdr [status|test|watch]"
	if len(args) > 1 {
		return errors.New(usage)
	}
	action := "status"
	if len(args) == 1 {
		action = args[0]
	}
	if ui.Fancy(w) && (action == "test" || action == "status" || action == "watch") {
		ui.Section(w, "▟█▙  Herdr / "+action, ui.Width(w))
	}
	switch action {
	case "test":
		if err := previewHerdr(ctx); err != nil {
			return err
		}
		_, err := fmt.Fprintln(w, "Herdr reported the preview shown. No access requested.")
		return err
	case "status", "watch":
		p, err := loadAgentPolicy()
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintf(w, "OmaSeal · %s · %s · Herdr CLI detected: %t\n", p.Mode, workdayRoute(p.PromptRoute), herdrPath() != ""); err != nil {
			return err
		}
		if p.Mode != "ask" || promptRoute(p) != "herdr" {
			if _, err = fmt.Fprintln(w, "Automatic Herdr requests are off. Use ask mode and select H in omaseal settings."); err != nil {
				return err
			}
		}
		if action == "watch" {
			return watchHerdr(ctx, w, requestPending, time.Second)
		}
		_, err = fmt.Fprintf(w, "Pending: %t · Check display with omaseal herdr test\n", requestPending())
		return err
	default:
		return errors.New(usage)
	}
}

// A read-only pane is useful when a client misses the transient toast.
func watchHerdr(ctx context.Context, w io.Writer, pending func() bool, interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var last bool
	for first := true; ; first = false {
		current := pending()
		if first || current != last {
			text := "No pending request. Watching · Ctrl+C to exit."
			if current {
				text = "Shared unlock requested. Check your desktop or use omaseal agentunlock --terminal in a private shell."
			}
			if _, err := fmt.Fprintln(w, text); err != nil {
				return err
			}
			last = current
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
