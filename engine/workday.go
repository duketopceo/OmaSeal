package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/duketopceo/OmaSeal/engine/ui"
)

func runWorkdaySettings() error {
	if !isStdinTTY() || !ui.IsTTY(os.Stderr) {
		return fmt.Errorf("unlock settings require an interactive terminal")
	}
	return editWorkday(setupReader, os.Stderr, herdrPath() != "", previewWorkday)
}

func previewWorkday(p AgentPolicy) error {
	if err := desktopConsent(context.Background(), p, true); err != nil {
		return fmt.Errorf("check your desktop helper and retry: %w", err)
	}
	if p.PromptRoute == "herdr" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := previewHerdr(ctx); err != nil {
			return fmt.Errorf("start Herdr and reconnect: %w", err)
		}
	}
	return nil
}

func workdayRoute(route string) string {
	switch route {
	case "", "manual":
		return "Manual"
	case "desktop":
		return "Desktop"
	case "herdr":
		return "Desktop + Herdr"
	default:
		return "Unknown"
	}
}

func workdayDuration(p AgentPolicy) string {
	unit := fmt.Sprintf("%dm", p.SessionMinutes)
	if p.SessionMinutes%60 == 0 {
		unit = fmt.Sprintf("%dh", p.SessionMinutes/60)
	}
	if p.KeepAlive {
		return unit + " idle"
	}
	return unit + " fixed"
}

func showWorkday(out io.Writer, p AgentPolicy, herdr bool) {
	store := "Secret Service"
	if _, ok := currentStore.(*nativeStore); ok {
		store = "Native"
	}
	now := agentNow().Local()
	capWindow := p.maxUnlockWindow()
	end := now.Add(min(p.sessionWindow(), capWindow))
	if ui.Fancy(out) {
		ui.Section(out, "▟█▙  OmaSeal / Unlock settings", ui.Width(out))
	} else {
		fmt.Fprintln(out)
		ui.Heading(out, "OmaSeal   /   Unlock settings")
	}
	fmt.Fprintf(out, "  Access     %s · %s\n  Duration   %s\n  Hard stop  %dh\n  Requests   %s\n",
		p.Mode, store, workdayDuration(p), int(capWindow/time.Hour), workdayRoute(p.PromptRoute))
	if p.Mode == "ask" {
		fmt.Fprintf(out, "  If unlocked now, ends without use:\n  %s\n", end.Format("Mon Jan 2 · 15:04 MST"))
		if p.KeepAlive {
			fmt.Fprintf(out, "  Latest     %s\n", now.Add(capWindow).Format("Mon 15:04 MST"))
		}
		fmt.Fprintln(out, "  Shared session. OS may lock sooner.")
	} else {
		fmt.Fprintln(out, "  Agent prompts require ask mode.")
	}
	if ui.Fancy(out) {
		ui.Section(out, "Duration", ui.Width(out))
	} else {
		fmt.Fprintln(out)
	}
	fmt.Fprintln(out, "  [1] 30m    [2] 4h    [3] 8h")
	fmt.Fprintln(out, ui.Accent(out, "  [4] Workday · 16h fixed"))
	fmt.Fprintln(out, "  [C] Custom fixed or idle")
	if ui.Fancy(out) {
		ui.Section(out, "Prompt route", ui.Width(out))
	} else {
		fmt.Fprintln(out)
	}
	fmt.Fprintln(out, "  [M] Manual    [D] Desktop")
	if herdr {
		fmt.Fprintln(out, "  [H] Desktop + paired Herdr")
	} else {
		fmt.Fprintln(out, "  No trusted Herdr install found.")
	}
	if ui.Fancy(out) {
		fmt.Fprintln(out)
	}
	fmt.Fprintln(out, ui.Accent(out, "  [S] Save      [Q] Cancel"))
	fmt.Fprint(out, "> ")
}

func editWorkday(in *bufio.Reader, out io.Writer, herdr bool, preview func(AgentPolicy) error) error {
	original, err := loadAgentPolicy()
	if err != nil {
		return err
	}
	p := original
	for {
		showWorkday(out, p, herdr)
		line, err := in.ReadString('\n')
		if err != nil {
			return err
		}
		key := strings.ToLower(strings.TrimSpace(line))
		switch key {
		case "", "q", "\x1b":
			return nil
		case "1", "2", "3", "4", "c":
			minutes := map[string]int{"1": 30, "2": 240, "3": 480, "4": 960}[key]
			idle := false
			if key == "c" {
				fmt.Fprint(out, "Minutes (e.g. 45 or 45 idle): ")
				value, err := in.ReadString('\n')
				if err != nil {
					return err
				}
				value = strings.ToLower(strings.TrimSpace(value))
				idle = strings.HasSuffix(value, " idle")
				minutes, err = strconv.Atoi(strings.TrimSuffix(value, " idle"))
				if err != nil {
					fmt.Fprintln(out, "Enter whole minutes.")
					continue
				}
			}
			limit := int(p.maxUnlockWindow() / time.Minute)
			if minutes < 1 || minutes > limit {
				fmt.Fprintf(out, "Choose 1 to %d minutes. Cap kept.\n", limit)
				continue
			}
			p.SessionMinutes, p.KeepAlive = minutes, idle
		case "m":
			p.PromptRoute = "manual"
		case "d", "h":
			if key == "h" && (!herdr || !ui.ConfirmLine(out, in, "Herdr paired to this host? [y/N] ")) {
				fmt.Fprintln(out, "Connect Herdr first.")
				continue
			}
			fmt.Fprintln(out, "Preview only. No access granted.")
			draft := p
			draft.PromptRoute = "desktop"
			question := "Saw desktop preview? [y/N] "
			if key == "h" {
				draft.PromptRoute = "herdr"
				question = "Saw both previews? [y/N] "
			}
			if err := preview(draft); err != nil {
				fmt.Fprintln(out, err)
				continue
			}
			if ui.ConfirmLine(out, in, question) {
				p = draft
			}
		case "s":
			if reflect.DeepEqual(original, p) || !ui.ConfirmLine(out, in, "Save unlock settings? [y/N] ") {
				return nil
			}
			if err := saveWorkday(original, p); err != nil {
				return err
			}
			fmt.Fprintln(out, "Saved. No session was opened.")
			return nil
		default:
			fmt.Fprintln(out, "Use a listed key, then Enter.")
		}
	}
}

func saveWorkday(original, p AgentPolicy) error {
	ctx, cancel := context.WithTimeout(context.Background(), modeChangeConfirmTimeout)
	defer cancel()
	reason := fmt.Sprintf("save shared unlock settings: %s, %s requests", workdayDuration(p), workdayRoute(p.PromptRoute))
	if runtime.GOOS == "windows" {
		ns, ok := currentStore.(*nativeStore)
		if !ok {
			return fmt.Errorf("settings require a native store on Windows")
		}
		pass, err := desktopPassphrase(ctx)
		if err != nil {
			return err
		}
		if _, err := ns.unwrapIdentityPass(pass); err != nil {
			return err
		}
	} else if err := requirePresenceStrict(ctx, reason, "use a local desktop to change unlock settings"); err != nil {
		return err
	}
	if err := updateAgentPolicy(&original, func(current *AgentPolicy) {
		current.SessionMinutes, current.KeepAlive = p.SessionMinutes, p.KeepAlive
		current.PromptRoute = p.PromptRoute
	}); err != nil {
		return err
	}
	WriteLog("agent settings saved: %s, %s requests", workdayDuration(p), workdayRoute(p.PromptRoute))
	return nil
}
