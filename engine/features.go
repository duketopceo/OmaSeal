package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
)

type featureCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type featureStatus struct {
	Name    string         `json:"name"`
	Title   string         `json:"title"`
	State   string         `json:"state"`
	Enabled bool           `json:"enabled"`
	Summary string         `json:"summary"`
	Checks  []featureCheck `json:"checks,omitempty"`
}

type featureDef struct {
	Name        string
	Title       string
	Description string
	Usage       string
	Status      func(detailed bool) featureStatus
	Enable      func(args []string, progress io.Writer) error
	Disable     func(args []string, progress io.Writer) error
}

func featureDefs() []featureDef {
	return []featureDef{hermesFeatureDef(), tailscaleSyncFeatureDef()}
}

func findFeature(name string) (featureDef, bool) {
	for _, f := range featureDefs() {
		if f.Name == name {
			return f, true
		}
	}
	return featureDef{}, false
}

func handleFeatures() {
	if code := runFeatures(os.Args[2:], os.Stdout, os.Stderr); code != 0 {
		os.Exit(code)
	}
}

func featureUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  omaseal features [list] [--json]")
	fmt.Fprintln(w, "  omaseal features status [name] [--json]")
	fmt.Fprintln(w, "  omaseal features enable <name> [flags]")
	fmt.Fprintln(w, "  omaseal features disable <name> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Optional capabilities that omit from the default install:")
	for _, f := range featureDefs() {
		fmt.Fprintf(w, "  %-15s %s\n", f.Name, f.Description)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run `omaseal features enable <name> --help` for feature flags.")
}

func runFeatures(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		args = []string{"list"}
	}
	// A leading flag is shorthand for `list --json`; keep --help working.
	if strings.HasPrefix(args[0], "-") && args[0] != "-h" && args[0] != "--help" {
		args = append([]string{"list"}, args...)
	}
	verb := args[0]
	rest := args[1:]
	switch verb {
	case "help", "-h", "--help":
		featureUsage(stdout)
		return 0
	case "list":
		return featureList(rest, stdout, stderr)
	case "status":
		return featureStatusCmd(rest, stdout, stderr)
	case "enable", "disable":
		return featureToggle(verb, rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "omaseal features: unknown command %q\n", verb)
		featureUsage(stderr)
		return 1
	}
}

func splitJSONFlag(args []string) ([]string, bool) {
	out := make([]string, 0, len(args))
	jsonOut := false
	for _, a := range args {
		if a == "--json" {
			jsonOut = true
			continue
		}
		out = append(out, a)
	}
	return out, jsonOut
}

func featureList(args []string, stdout, stderr io.Writer) int {
	rest, jsonOut := splitJSONFlag(args)
	if len(rest) > 0 {
		if len(rest) == 1 && (rest[0] == "-h" || rest[0] == "--help") {
			featureUsage(stdout)
			return 0
		}
		fmt.Fprintf(stderr, "omaseal features list: unexpected argument %q\n", rest[0])
		return 1
	}
	rows := make([]featureStatus, 0, len(featureDefs()))
	for _, f := range featureDefs() {
		rows = append(rows, f.Status(false))
	}
	if jsonOut {
		return writeFeatureJSON(stdout, stderr, rows)
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATE\tSUMMARY")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Name, r.State, r.Summary)
	}
	tw.Flush()
	return 0
}

func featureStatusCmd(args []string, stdout, stderr io.Writer) int {
	rest, jsonOut := splitJSONFlag(args)
	if len(rest) > 1 {
		fmt.Fprintln(stderr, "usage: omaseal features status [name] [--json]")
		return 1
	}
	var rows []featureStatus
	if len(rest) == 1 {
		if rest[0] == "-h" || rest[0] == "--help" {
			fmt.Fprintln(stdout, "Usage: omaseal features status [name] [--json]")
			return 0
		}
		f, ok := findFeature(rest[0])
		if !ok {
			fmt.Fprintf(stderr, "omaseal features: unknown feature %q (available: %s)\n", rest[0], featureNames())
			return 1
		}
		rows = []featureStatus{f.Status(true)}
	} else {
		for _, f := range featureDefs() {
			rows = append(rows, f.Status(true))
		}
	}
	if jsonOut {
		if len(rows) == 1 && len(rest) == 1 {
			return writeFeatureJSON(stdout, stderr, rows[0])
		}
		return writeFeatureJSON(stdout, stderr, rows)
	}
	for i, r := range rows {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		fmt.Fprintf(stdout, "%s — %s\n", r.Name, r.State)
		fmt.Fprintf(stdout, "  %s\n", r.Summary)
		for _, c := range r.Checks {
			mark := "ok"
			if !c.OK {
				mark = "warn"
			}
			fmt.Fprintf(stdout, "  [%s] %s: %s\n", mark, c.Name, c.Detail)
		}
	}
	return 0
}

func featureToggle(verb string, args []string, stdout, stderr io.Writer) int {
	rest, jsonOut := splitJSONFlag(args)
	if len(rest) == 0 {
		fmt.Fprintf(stderr, "omaseal features %s: missing feature name (available: %s)\n", verb, featureNames())
		if verb == "enable" {
			fmt.Fprintln(stderr, "Usage: omaseal features enable <name> [flags]")
		} else {
			fmt.Fprintln(stderr, "Usage: omaseal features disable <name>")
		}
		return 1
	}
	if rest[0] == "-h" || rest[0] == "--help" {
		if verb == "enable" {
			fmt.Fprintln(stdout, "Usage: omaseal features enable <name> [flags]")
			fmt.Fprintln(stdout, "  hermes          Install and configure the Hermes secret source")
			fmt.Fprintln(stdout, "  tailscale-sync  Configure read-only device sync over Tailscale")
			return 0
		}
		fmt.Fprintln(stdout, "Usage: omaseal features disable <name>")
		return 0
	}
	name := rest[0]
	f, ok := findFeature(name)
	if !ok {
		fmt.Fprintf(stderr, "omaseal features: unknown feature %q (available: %s)\n", name, featureNames())
		return 1
	}
	for _, a := range rest[1:] {
		if a == "-h" || a == "--help" {
			fmt.Fprintln(stdout, f.Usage)
			return 0
		}
	}
	var err error
	if verb == "enable" {
		err = f.Enable(rest[1:], stderr)
	} else {
		err = f.Disable(rest[1:], stderr)
	}
	if err != nil {
		fmt.Fprintf(stderr, "omaseal features %s %s: %v\n", verb, name, err)
		return 1
	}
	status := f.Status(true)
	if jsonOut {
		return writeFeatureJSON(stdout, stderr, status)
	}
	fmt.Fprintf(stdout, "%s: %s\n  %s\n", status.Name, status.State, status.Summary)
	return 0
}

func writeFeatureJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "omaseal features: encode JSON: %v\n", err)
		return 1
	}
	return 0
}

func featureNames() string {
	names := make([]string, 0, len(featureDefs()))
	for _, f := range featureDefs() {
		names = append(names, f.Name)
	}
	return strings.Join(names, ", ")
}
