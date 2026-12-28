package main

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/duketopceo/OmaSeal/engine/ui"
)

//go:embed assets/hermes/plugin.yaml assets/hermes/__init__.py assets/hermes/omaseal_source.py
var hermesPluginFS embed.FS

const hermesPluginDirName = "omaseal"
const hermesPluginAssetRoot = "assets/hermes"

func hermesFeatureDef() featureDef {
	return featureDef{
		Name:        "hermes",
		Title:       "Hermes secret source",
		Description: "Resolve Hermes env secrets from OmaSeal",
		Usage: `omaseal features enable hermes [--env NAME=service/account]... [--yes]
  --env NAME=REF   Map an environment variable to an OmaSeal service/account (repeatable)
  --yes            Never prompt; requires existing mappings or at least one --env
Re-running enable updates managed plugin files and merges mappings.
` + "Usage: omaseal features disable hermes",
		Status:  hermesStatus,
		Enable:  enableHermesFeature,
		Disable: disableHermesFeature,
	}
}

func hermesHomePath() (string, error) {
	if v := strings.TrimSpace(os.Getenv("HERMES_HOME")); v != "" {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find Hermes home: %w", err)
	}
	return filepath.Join(home, ".hermes"), nil
}

func hermesConfigPathAt(home string) string { return filepath.Join(home, "config.yaml") }
func hermesPluginPathAt(home string) string {
	return filepath.Join(home, "plugins", hermesPluginDirName)
}

func hermesEmbeddedNames() ([]string, error) {
	entries, err := hermesPluginFS.ReadDir(hermesPluginAssetRoot)
	if err != nil {
		return nil, fmt.Errorf("read embedded Hermes plugin: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

func hermesEmbeddedFile(name string) ([]byte, error) {
	return hermesPluginFS.ReadFile(hermesPluginAssetRoot + "/" + name)
}

func hermesPluginCheck(home string, st featureOwnedState) (ok bool, detail string) {
	dir := hermesPluginPathAt(home)
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, "plugin not installed at " + dir
	}
	if err != nil {
		return false, fmt.Sprintf("cannot inspect %s: %v", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return false, fmt.Sprintf("external symlink cannot be resolved: %v", err)
		}
		return true, "external symlink -> " + target + " (left unmanaged)"
	}
	if !info.IsDir() {
		return false, dir + " is not a directory"
	}
	names, err := hermesEmbeddedNames()
	if err != nil {
		return false, err.Error()
	}
	missing, outdated, modified := []string{}, []string{}, []string{}
	for _, name := range names {
		want, err := hermesEmbeddedFile(name)
		if err != nil {
			return false, err.Error()
		}
		path := filepath.Join(dir, name)
		got, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, name)
			continue
		}
		if err != nil {
			return false, fmt.Sprintf("cannot read %s: %v", path, err)
		}
		if bytesSHA256(got) == bytesSHA256(want) {
			continue
		}
		if recorded, owned := st.Files[path]; owned && bytesSHA256(got) == recorded {
			outdated = append(outdated, name)
		} else {
			modified = append(modified, name)
		}
	}
	if len(missing) > 0 {
		return false, "missing plugin files: " + strings.Join(missing, ", ")
	}
	if len(outdated) > 0 {
		return false, "outdated managed plugin files (re-run enable): " + strings.Join(outdated, ", ")
	}
	if len(modified) > 0 {
		return false, "user-modified plugin files left untouched: " + strings.Join(modified, ", ")
	}
	if len(st.Files) > 0 {
		return true, "managed plugin files match the embedded plugin"
	}
	return true, "installed plugin files match the embedded plugin"
}

func hermesStatus(detailed bool) featureStatus {
	out := featureStatus{Name: "hermes", Title: "Hermes secret source", Enabled: false, State: "disabled"}
	home, err := hermesHomePath()
	if err != nil {
		out.State = "degraded"
		out.Summary = err.Error()
		return out
	}
	configPath := hermesConfigPathAt(home)
	add := func(name string, ok bool, detail string) {
		if detailed {
			out.Checks = append(out.Checks, featureCheck{Name: name, OK: ok, Detail: detail})
		}
	}
	if _, err := os.Stat(home); err != nil {
		out.Summary = fmt.Sprintf("Hermes home not found at %s", home)
		add("hermes-home", false, out.Summary)
		return out
	}
	add("hermes-home", true, home)
	data, err := os.ReadFile(configPath)
	if errors.Is(err, os.ErrNotExist) {
		out.Summary = fmt.Sprintf("Hermes config not found at %s", configPath)
		add("hermes-config", false, out.Summary)
		return out
	}
	if err != nil {
		out.State = "degraded"
		out.Summary = fmt.Sprintf("cannot read %s: %v", configPath, err)
		add("hermes-config", false, out.Summary)
		return out
	}
	add("hermes-config", true, configPath)
	view, err := parseHermesSecretView(data)
	if err != nil {
		out.State = "degraded"
		out.Summary = fmt.Sprintf("cannot inspect Hermes config: %v", err)
		add("hermes-yaml", false, err.Error())
		return out
	}
	add("hermes-yaml", true, "plugins.enabled and secrets.omaseal parsed")
	binaryPresent := true
	if _, err := exec.LookPath("omaseal"); err != nil {
		binaryPresent = false
		add("omaseal-binary", false, "omaseal not found on PATH")
	} else {
		add("omaseal-binary", true, "omaseal found on PATH")
	}
	add("plugin-enabled", view.PluginEnabled, enabledDetail(view.PluginEnabled, "omaseal is in plugins.enabled", "omaseal is not in plugins.enabled"))
	secretOK := view.SecretPresent && view.SecretEnabled
	secretDetail := "secrets.omaseal is enabled"
	if !view.SecretPresent {
		secretDetail = "secrets.omaseal is absent"
	} else if !view.SecretEnabled {
		secretDetail = "secrets.omaseal.enabled is not true"
	}
	add("secrets-config", secretOK, secretDetail)
	envOK := len(view.Env) > 0 && !view.EnvUnsupported
	envDetail := fmt.Sprintf("%d env mapping(s)", len(view.Env))
	if view.EnvUnsupported {
		envDetail = "secrets.omaseal.env uses an unsupported shape"
	} else if len(view.Env) == 0 {
		envDetail = "no env mappings configured"
	}
	add("env-mappings", envOK, envDetail)
	pluginOK, pluginDetail := hermesPluginCheck(home, mustFeatureState("hermes"))
	add("plugin-files", pluginOK, pluginDetail)

	configured := view.PluginEnabled || view.SecretPresent
	if !configured {
		out.Summary = "not configured (run `omaseal features enable hermes`)"
		return out
	}
	if view.PluginEnabled && secretOK && envOK && pluginOK && binaryPresent {
		out.Enabled = true
		out.State = "enabled"
		out.Summary = fmt.Sprintf("enabled with %d env mapping(s)", len(view.Env))
		return out
	}
	out.State = "degraded"
	reasons := []string{}
	if !view.PluginEnabled {
		reasons = append(reasons, "plugin not enabled")
	}
	if !secretOK {
		reasons = append(reasons, "secrets.omaseal not enabled")
	}
	if !envOK {
		reasons = append(reasons, "no usable env mappings")
	}
	if !pluginOK {
		reasons = append(reasons, "plugin files need attention")
	}
	if !binaryPresent {
		reasons = append(reasons, "omaseal binary not on PATH")
	}
	out.Summary = "degraded: " + strings.Join(reasons, ", ")
	return out
}

func enabledDetail(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

func mustFeatureState(name string) featureOwnedState {
	st, err := loadFeatureState(name)
	if err != nil {
		return featureOwnedState{Files: map[string]string{}}
	}
	return st
}

// parseHermesEnableFlags accepts only the documented flags so typos fail
// before any file changes.
func parseHermesEnableFlags(args []string) (specs []string, yes bool, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--yes" || a == "-y":
			yes = true
		case a == "--env":
			if i+1 >= len(args) {
				return nil, false, errors.New("--env requires NAME=service/account")
			}
			i++
			specs = append(specs, args[i])
		case strings.HasPrefix(a, "--env="):
			specs = append(specs, strings.TrimPrefix(a, "--env="))
		case a == "-h" || a == "--help":
			return nil, false, errors.New("usage: omaseal features enable hermes [--env NAME=service/account]... [--yes]")
		default:
			return nil, false, fmt.Errorf("unknown flag %q", a)
		}
	}
	return specs, yes, nil
}

func promptLine(question string) (string, error) {
	fmt.Fprint(os.Stderr, question)
	line, err := setupReader.ReadString('\n')
	line = strings.TrimSpace(line)
	if err != nil {
		if errors.Is(err, io.EOF) && line != "" {
			return line, nil
		}
		return line, err
	}
	return line, nil
}

func mergeHermesMappings(existing map[string]string, explicit []hermesEnvMapping) (map[string]string, error) {
	merged := map[string]string{}
	for name, raw := range existing {
		if !hermesEnvNameRE.MatchString(name) {
			return nil, fmt.Errorf("existing secrets.omaseal.env variable %q is invalid; fix it before enabling", name)
		}
		if _, err := normalizeHermesRef(raw); err != nil {
			return nil, fmt.Errorf("existing secrets.omaseal.env.%s: %w", name, err)
		}
		// Preserve the user's spelling (for example omaseal:// refs) when
		// they did not ask to replace it.
		merged[name] = strings.TrimSpace(raw)
	}
	for _, m := range explicit {
		merged[m.Name] = m.Ref
	}
	return merged, nil
}

func interactiveHermesMappings(existing map[string]string) error {
	if len(existing) > 0 {
		fmt.Fprintf(os.Stderr, "  preserving %d existing mapping(s)\n", len(existing))
		if !ui.Confirm("Add another mapping?", setupReader) {
			return nil
		}
	}
	for {
		line, err := promptLine("ENV_VAR=service/account (blank to finish): ")
		if err != nil {
			if errors.Is(err, io.EOF) && line == "" {
				break
			}
			return fmt.Errorf("read mapping: %w", err)
		}
		if line == "" {
			break
		}
		name, ref, ok := strings.Cut(line, "=")
		if !ok {
			fmt.Fprintln(os.Stderr, "  enter NAME=service/account")
			continue
		}
		name = strings.TrimSpace(name)
		norm, err := normalizeHermesRef(ref)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %v\n", err)
			continue
		}
		if !hermesEnvNameRE.MatchString(name) {
			fmt.Fprintf(os.Stderr, "  invalid environment variable name %q\n", name)
			continue
		}
		existing[name] = norm
	}
	return nil
}

func enableHermesFeature(args []string, progress io.Writer) error {
	specs, yes, err := parseHermesEnableFlags(args)
	if err != nil {
		return err
	}
	explicit, err := parseHermesEnvMappings(specs)
	if err != nil {
		return err
	}
	home, err := hermesHomePath()
	if err != nil {
		return err
	}
	info, err := os.Stat(home)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("hermes home %s does not exist; install Hermes and run it once first", home)
	}
	configPath := hermesConfigPathAt(home)
	data, mode, err := readConfigPreservingMode(configPath)
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(configPath); statErr != nil {
		return fmt.Errorf("hermes config %s does not exist; run Hermes once first", configPath)
	}
	view, err := parseHermesSecretView(data)
	if err != nil {
		return err
	}
	if view.EnvUnsupported {
		return errors.New("secrets.omaseal.env uses an inline or nested map; convert it to a block before enabling")
	}
	merged, err := mergeHermesMappings(view.Env, explicit)
	if err != nil {
		return err
	}
	if len(explicit) == 0 && !yes && stdinIsTTY() {
		if err := interactiveHermesMappings(view.Env); err != nil {
			return err
		}
		merged, err = mergeHermesMappings(view.Env, nil)
		if err != nil {
			return err
		}
	}
	if len(merged) == 0 {
		return errors.New("no env mappings configured; pass --env NAME=service/account")
	}
	names := make([]string, 0, len(merged))
	for name := range merged {
		names = append(names, name)
	}
	sort.Strings(names)
	mappings := make([]hermesEnvMapping, 0, len(names))
	for _, name := range names {
		mappings = append(mappings, hermesEnvMapping{Name: name, Ref: merged[name]})
	}
	newYAML, err := enableHermesYAML(data, mappings)
	if err != nil {
		return err
	}

	st, err := loadFeatureState("hermes")
	if err != nil {
		return err
	}
	externalPlugin, err := installHermesPlugin(home, &st, progress)
	if err != nil {
		return err
	}
	if err := saveFeatureState("hermes", st); err != nil {
		return err
	}
	// Write the YAML after the plugin is ready, so a failed install never
	// enables a plugin Hermes cannot import.
	if string(newYAML) != string(data) {
		if err := writeFileMode(configPath, newYAML, mode); err != nil {
			return err
		}
		fmt.Fprintf(progress, "  enabled omaseal in %s\n", configPath)
	} else {
		fmt.Fprintf(progress, "  %s already has the Hermes feature configured\n", configPath)
	}
	// Static verification: parse the written file and compare plugin bytes.
	// This does not start Hermes or read any secret value.
	written, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("verify Hermes config: %w", err)
	}
	verify, err := parseHermesSecretView(written)
	if err != nil {
		return fmt.Errorf("verify Hermes config: %w", err)
	}
	if !verify.PluginEnabled || !verify.SecretEnabled || verify.EnvUnsupported {
		return errors.New("verify Hermes config: omaseal did not remain enabled")
	}
	for _, m := range mappings {
		if verify.Env[m.Name] != m.Ref {
			return fmt.Errorf("verify Hermes config: mapping %s did not persist", m.Name)
		}
	}
	if externalPlugin {
		fmt.Fprintf(progress, "  plugin directory %s is an external symlink; left untouched\n", hermesPluginPathAt(home))
	} else {
		fmt.Fprintf(progress, "  installed Hermes plugin at %s\n", hermesPluginPathAt(home))
	}
	fmt.Fprintf(progress, "  verified %d env mapping(s) without reading secret values\n", len(mappings))
	fmt.Fprintln(progress, "  restart Hermes to load the plugin")
	return nil
}

// installHermesPlugin installs or upgrades the embedded plugin while refusing
// to overwrite a non-managed or user-edited copy.
func installHermesPlugin(home string, st *featureOwnedState, progress io.Writer) (external bool, err error) {
	dir := hermesPluginPathAt(home)
	info, statErr := os.Lstat(dir)
	if errors.Is(statErr, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return false, fmt.Errorf("create plugin directory: %w", err)
		}
	} else if statErr != nil {
		return false, statErr
	} else if info.Mode()&os.ModeSymlink != 0 {
		if _, err := filepath.EvalSymlinks(dir); err != nil {
			return false, fmt.Errorf("plugin symlink %s cannot be resolved: %w (move it aside before enabling)", dir, err)
		}
		return true, nil
	} else if !info.IsDir() {
		return false, fmt.Errorf("%s is not a directory; move it aside before enabling", dir)
	}
	names, err := hermesEmbeddedNames()
	if err != nil {
		return false, err
	}
	type pendingFile struct {
		path string
		data []byte
	}
	var pending []pendingFile
	for _, name := range names {
		want, err := hermesEmbeddedFile(name)
		if err != nil {
			return false, err
		}
		path := filepath.Join(dir, name)
		got, readErr := os.ReadFile(path)
		recorded, owned := st.Files[path]
		if errors.Is(readErr, os.ErrNotExist) {
			pending = append(pending, pendingFile{path, want})
			continue
		}
		if readErr != nil {
			return false, fmt.Errorf("read %s: %w", path, readErr)
		}
		gotHash, wantHash := bytesSHA256(got), bytesSHA256(want)
		if gotHash == wantHash {
			// Keep ownership only if OmaSeal already recorded this file. A
			// pre-existing user copy with identical bytes is left unmanaged so
			// disable never deletes files OmaSeal did not install.
			if owned {
				st.Files[path] = wantHash
			}
			continue
		}
		if owned && gotHash == recorded {
			// Ours and unmodified: safe to upgrade to the embedded version.
			pending = append(pending, pendingFile{path, want})
			continue
		}
		if owned {
			return false, fmt.Errorf("%s was edited after OmaSeal installed it; refusing to overwrite it", path)
		}
		return false, fmt.Errorf("%s already exists and is not managed by OmaSeal; move it aside or keep using the manual setup", path)
	}
	for _, p := range pending {
		if err := writeFileMode(p.path, p.data, 0o644); err != nil {
			return false, fmt.Errorf("install plugin file: %w", err)
		}
		st.Files[p.path] = bytesSHA256(p.data)
	}
	return false, nil
}

func disableHermesFeature(args []string, progress io.Writer) error {
	if len(args) > 0 {
		a := args[0]
		if a == "-h" || a == "--help" {
			return errors.New("usage: omaseal features disable hermes")
		}
		return fmt.Errorf("unknown flag %q", a)
	}
	home, err := hermesHomePath()
	if err != nil {
		return err
	}
	configPath := hermesConfigPathAt(home)
	data, mode, err := readConfigPreservingMode(configPath)
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(configPath); statErr == nil {
		updated, err := disableHermesYAML(data)
		if err != nil {
			return err
		}
		if string(updated) != string(data) {
			if err := writeFileMode(configPath, updated, mode); err != nil {
				return err
			}
			fmt.Fprintf(progress, "  removed omaseal from %s\n", configPath)
		} else {
			fmt.Fprintf(progress, "  %s had no omaseal entries\n", configPath)
		}
	} else if errors.Is(statErr, os.ErrNotExist) {
		fmt.Fprintf(progress, "  Hermes config %s is absent; nothing to edit\n", configPath)
	} else {
		return statErr
	}
	st, err := loadFeatureState("hermes")
	if err != nil {
		return err
	}
	managedBefore := len(st.Files)
	left, errs := removeManagedFiles(&st, ownedPaths(st))
	for _, p := range left {
		fmt.Fprintf(progress, "  left %s in place (modified after install)\n", p)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	dir := hermesPluginPathAt(home)
	if info, err := os.Lstat(dir); err == nil && info.IsDir() {
		// Only removes an empty directory; unrelated files keep it alive.
		_ = os.Remove(dir)
	} else if err == nil && info.Mode()&os.ModeSymlink != 0 {
		fmt.Fprintf(progress, "  left external plugin symlink %s in place\n", dir)
	}
	if err := removeFeatureState("hermes"); err != nil {
		return err
	}
	if len(left) == 0 && managedBefore > 0 {
		fmt.Fprintln(progress, "  removed managed Hermes plugin files")
	} else if managedBefore == 0 {
		fmt.Fprintln(progress, "  no managed Hermes plugin files needed removal")
	}
	return nil
}
