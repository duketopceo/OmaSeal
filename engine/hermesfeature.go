package main

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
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

func hermesExternalPluginMissing(target string) ([]string, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("external symlink target %s cannot be read: %w", target, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("external symlink target %s is not a directory", target)
	}
	names, err := hermesEmbeddedNames()
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, name := range names {
		path := filepath.Join(target, name)
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, name)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect external plugin file %s: %w", path, err)
		}
		if info.IsDir() {
			missing = append(missing, name)
		}
	}
	return missing, nil
}

func hermesPluginCheck(home string, st featureOwnedState) (ok bool, detail string) {
	adoptHermesSpelling(&st, home)
	dir := hermesPluginPathAt(home)
	link, linkErr := managedPathSymlink(dir)
	if linkErr != nil {
		return false, fmt.Sprintf("cannot inspect %s: %v", dir, linkErr)
	}
	if link != "" {
		if link != dir {
			return false, fmt.Sprintf("plugin path traverses symlink %s (left unmanaged)", link)
		}
		target, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return false, fmt.Sprintf("external symlink cannot be resolved: %v", err)
		}
		missing, err := hermesExternalPluginMissing(target)
		if err != nil {
			return false, err.Error()
		}
		if len(missing) > 0 {
			return false, fmt.Sprintf("external symlink -> %s missing plugin files: %s", target, strings.Join(missing, ", "))
		}
		return true, "external symlink -> " + target + " (left unmanaged)"
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, "plugin not installed at " + dir
	}
	if err != nil {
		return false, fmt.Sprintf("cannot inspect %s: %v", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Sprintf("plugin symlink %s appeared during inspection; retry enable", dir)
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
		fileLink, linkErr := firstSymlinkBelow(dir, path)
		if linkErr != nil {
			return false, fmt.Sprintf("cannot inspect %s: %v", path, linkErr)
		}
		if fileLink != "" {
			return false, fmt.Sprintf("plugin file %s traverses symlink %s; left untouched", path, fileLink)
		}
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
	binaryPresent, binaryDetail := hermesBinary(view.BinaryPath)
	add("omaseal-binary", binaryPresent, binaryDetail)
	add("plugin-enabled", view.PluginEnabled, enabledDetail(view.PluginEnabled, "omaseal is in plugins.enabled", "omaseal is not in plugins.enabled"))
	if view.PluginDisabled {
		add("plugin-not-disabled", false, "omaseal is also in plugins.disabled; remove it there")
	}
	secretOK := view.SecretPresent && view.SecretEnabled
	secretDetail := "secrets.omaseal is enabled"
	if !view.SecretPresent {
		secretDetail = "secrets.omaseal is absent"
	} else if !view.SecretEnabled {
		secretDetail = "secrets.omaseal.enabled is not true"
	}
	add("secrets-config", secretOK, secretDetail)
	// Count what the plugin will accept; it skips the rest with a warning.
	usable := 0
	var invalid []string
	for name, raw := range view.Env {
		if _, err := normalizeHermesRef(raw); err != nil || !hermesEnvNameRE.MatchString(name) {
			invalid = append(invalid, name)
		} else {
			usable++
		}
	}
	sort.Strings(invalid)
	envOK := usable > 0 && !view.EnvUnsupported
	envDetail := fmt.Sprintf("%d env mapping(s)", usable)
	if len(invalid) > 0 {
		envDetail += "; skipped as invalid: " + printableOnly(strings.Join(invalid, ", "))
	}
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
	if view.PluginEnabled && !view.PluginDisabled && secretOK && envOK && pluginOK && binaryPresent {
		out.Enabled = true
		out.State = "enabled"
		out.Summary = fmt.Sprintf("enabled with %d env mapping(s)", usable)
		return out
	}
	out.State = "degraded"
	reasons := []string{}
	if !view.PluginEnabled {
		reasons = append(reasons, "plugin not enabled")
	}
	if view.PluginDisabled {
		reasons = append(reasons, "omaseal is in plugins.disabled")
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
		if view.BinaryPath == "" {
			reasons = append(reasons, "omaseal binary not on PATH")
		} else {
			reasons = append(reasons, "omaseal binary_path is not executable")
		}
	}
	out.Summary = "degraded: " + strings.Join(reasons, ", ")
	return out
}

var lookupUserHome = func(name string) (string, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// expandUserPath expands "~" and "~name" as Python's expanduser does for the
// plugin; a path it cannot expand is returned unchanged.
func expandUserPath(path string) string {
	rest, ok := strings.CutPrefix(path, "~")
	if !ok {
		return path
	}
	name, tail, _ := strings.Cut(rest, "/")
	var home string
	var err error
	if name == "" {
		home, err = os.UserHomeDir()
	} else {
		home, err = lookupUserHome(name)
	}
	if err != nil {
		return path
	}
	return filepath.Join(home, tail)
}

// hermesBinary finds omaseal the way the plugin does: an executable
// binary_path wins, and a configured one that is not executable is not
// replaced by a search of PATH.
func hermesBinary(configured string) (bool, string) {
	if configured == "" {
		if _, err := exec.LookPath("omaseal"); err != nil {
			return false, "omaseal not found on PATH"
		}
		return true, "omaseal found on PATH"
	}
	path := expandUserPath(configured)
	if !strings.ContainsRune(path, os.PathSeparator) {
		path = "." + string(os.PathSeparator) + path
	}
	if _, err := exec.LookPath(path); err != nil {
		return false, "secrets.omaseal.binary_path is not an executable file: " + printableOnly(configured)
	}
	return true, "using secrets.omaseal.binary_path"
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
	replaced := map[string]bool{}
	for _, m := range explicit {
		replaced[m.Name] = true
	}
	for name, raw := range existing {
		if replaced[name] {
			continue
		}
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

func enableHermesFeature(args []string, progress io.Writer) (retErr error) {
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
	// Held from the first config read through verification, so a concurrent
	// run cannot write over this one's change.
	lock, err := acquireFeatureOperationLock("hermes")
	if err != nil {
		return err
	}
	defer closeFeatureOperationLock(lock, &retErr)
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
	if moved, err := st.relocated(configPath); err != nil {
		return err
	} else if moved {
		return fmt.Errorf("hermes home %s now resolves to a different directory than at install; refusing to write to it", home)
	}
	externalPlugin, rollback, err := installHermesPlugin(home, &st, progress)
	if err != nil {
		return err
	}
	if err := st.recordDir(configPath); err != nil {
		return err
	}
	if err := saveFeatureState("hermes", st); err != nil {
		if rollback != nil {
			if rollbackErr := rollback(); rollbackErr != nil {
				return errors.Join(err, fmt.Errorf("roll back Hermes plugin files: %w", rollbackErr))
			}
		}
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
	if verify.PluginDisabled {
		fmt.Fprintf(progress, "  warning: omaseal is also in plugins.disabled in %s, so Hermes may not load it; remove it there\n", configPath)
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

// hermesOwnedPaths returns the recorded plugin files of one Hermes home,
// matched by spelling or, for a home reached by another spelling, by where
// its directory resolved at install. Only the home is resolved: following a
// symlinked plugin directory would claim another home's files.
func hermesOwnedPaths(st featureOwnedState, home string) []string {
	dir := hermesPluginPathAt(filepath.Clean(home))
	realHome, err := resolveDir(filepath.Clean(home))
	resolved := hermesPluginPathAt(realHome)
	var out []string
	for _, p := range ownedPaths(st) {
		if filepath.Dir(p) == dir || (err == nil && st.Dirs[p] == resolved) {
			out = append(out, p)
		}
	}
	return out
}

// adoptHermesSpelling returns this home's plugin files after moving records
// made under another spelling of the home to the one in use now, which the
// symlink check accepts. It also drops that spelling's config record, so the
// home is not reported as configured elsewhere.
func adoptHermesSpelling(st *featureOwnedState, home string) []string {
	home = filepath.Clean(home)
	dir := hermesPluginPathAt(home)
	seen := map[string]bool{}
	var out []string
	for _, p := range hermesOwnedPaths(*st, home) {
		current := filepath.Join(dir, filepath.Base(p))
		if current != p {
			// Keep the hash that describes the file, if either record does.
			data, err := os.ReadFile(current)
			if _, ok := st.Files[current]; !ok || (err == nil && bytesSHA256(data) == st.Files[p]) {
				st.Files[current] = st.Files[p]
				st.Dirs[current] = st.Dirs[p]
			}
			delete(st.Files, p)
			delete(st.Dirs, p)
		}
		if !seen[current] {
			seen[current] = true
			out = append(out, current)
		}
	}
	if realHome, err := resolveDir(home); err == nil {
		for p, d := range st.Dirs {
			if filepath.Base(p) == "config.yaml" && d == realHome {
				delete(st.Dirs, p)
			}
		}
	}
	return out
}

func otherHermesConfigs(st featureOwnedState) []string {
	var out []string
	for p := range st.Dirs {
		if filepath.Base(p) == "config.yaml" {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// installHermesPlugin installs or upgrades the embedded plugin while refusing
// to overwrite a non-managed or user-edited copy. It returns a rollback that
// restores files if persisting ownership state fails after the writes.
func installHermesPlugin(home string, st *featureOwnedState, progress io.Writer) (external bool, rollback func() error, err error) {
	// Before any write: a swapped home must not receive files either. Another
	// home that moved is not this command's concern.
	// Records made under another spelling of the home move to this one, so the
	// per-file lookups below find them.
	spelled := adoptHermesSpelling(st, home)
	mine := featureOwnedState{Files: map[string]string{}, Dirs: st.Dirs}
	for _, p := range spelled {
		mine.Files[p] = st.Files[p]
	}
	if err := mine.checkNotRelocated(); err != nil {
		return false, nil, fmt.Errorf("%w; refusing to write to it", err)
	}
	dir := hermesPluginPathAt(home)
	link, err := managedPathSymlink(dir)
	if err != nil {
		return false, nil, err
	}
	if link != "" {
		if link != dir {
			return false, nil, fmt.Errorf("plugin path %s traverses symlink %s; refusing to write through it", dir, link)
		}
		target, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return false, nil, fmt.Errorf("plugin symlink %s cannot be resolved: %w (move it aside before enabling)", dir, err)
		}
		missing, err := hermesExternalPluginMissing(target)
		if err != nil {
			return false, nil, err
		}
		if len(missing) > 0 {
			return false, nil, fmt.Errorf("plugin symlink %s -> %s is missing plugin files: %s (update the external plugin and retry)", dir, target, strings.Join(missing, ", "))
		}
		return true, nil, nil
	}
	info, statErr := os.Lstat(dir)
	if errors.Is(statErr, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return false, nil, fmt.Errorf("create plugin directory: %w", err)
		}
		if err := rejectManagedSymlink(dir); err != nil {
			return false, nil, err
		}
	} else if statErr != nil {
		return false, nil, statErr
	} else if info.Mode()&os.ModeSymlink != 0 {
		return false, nil, fmt.Errorf("plugin symlink %s appeared during installation; retry enable", dir)
	} else if !info.IsDir() {
		return false, nil, fmt.Errorf("%s is not a directory; move it aside before enabling", dir)
	}
	names, err := hermesEmbeddedNames()
	if err != nil {
		return false, nil, err
	}
	type pendingFile struct {
		path string
		data []byte
	}
	var pending []pendingFile
	for _, name := range names {
		want, err := hermesEmbeddedFile(name)
		if err != nil {
			return false, nil, err
		}
		path := filepath.Join(dir, name)
		fileLink, linkErr := firstSymlinkBelow(dir, path)
		if linkErr != nil {
			return false, nil, fmt.Errorf("inspect %s: %w", path, linkErr)
		}
		if fileLink != "" {
			return false, nil, fmt.Errorf("plugin file %s traverses symlink %s; refusing to write through it", path, fileLink)
		}
		got, readErr := os.ReadFile(path)
		recorded, owned := st.Files[path]
		if errors.Is(readErr, os.ErrNotExist) {
			pending = append(pending, pendingFile{path, want})
			continue
		}
		if readErr != nil {
			return false, nil, fmt.Errorf("read %s: %w", path, readErr)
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
			return false, nil, fmt.Errorf("%s was edited after OmaSeal installed it; refusing to overwrite it", path)
		}
		return false, nil, fmt.Errorf("%s already exists and is not managed by OmaSeal; move it aside or keep using the manual setup", path)
	}
	snapshots := make([]managedFileSnapshot, 0, len(pending))
	for _, p := range pending {
		snap, err := snapshotManagedFile(p.path)
		if err != nil {
			return false, nil, err
		}
		snap.Installed = p.data
		snapshots = append(snapshots, snap)
	}
	for i, p := range pending {
		if err := writeFileMode(p.path, p.data, 0o644); err != nil {
			restoreErr := restoreManagedFileSnapshots(snapshots[:i])
			return false, nil, errors.Join(fmt.Errorf("install plugin file: %w", err), restoreErr)
		}
		if err := st.recordFile(p.path, bytesSHA256(p.data)); err != nil {
			return false, nil, errors.Join(err, restoreManagedFileSnapshots(snapshots[:i+1]))
		}
	}
	return false, func() error {
		return restoreManagedFileSnapshots(snapshots)
	}, nil
}

func disableHermesFeature(args []string, progress io.Writer) (retErr error) {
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
	lock, err := acquireFeatureOperationLock("hermes")
	if err != nil {
		return err
	}
	defer closeFeatureOperationLock(lock, &retErr)
	st, err := loadFeatureState("hermes")
	if err != nil {
		return err
	}
	// Checked before the config edit, which would also land in a swapped home.
	// A swapped plugin directory alone is handled per file below.
	if moved, err := st.relocated(configPath); err != nil {
		return err
	} else if moved {
		return fmt.Errorf("hermes home %s now resolves to a different directory than at install; nothing was changed. Restore the original location, or remove the omaseal entries and plugin by hand and delete %s", home, featureStatePath("hermes"))
	}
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
			// This removes the whole block, including anything added by hand.
			backup, err := writeBackupCopy(configPath, "omaseal-bak", data, mode)
			if err != nil {
				return fmt.Errorf("%w; nothing was changed", err)
			}
			fmt.Fprintf(progress, "  saved the previous config to %s\n", backup)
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
	// One state file covers every Hermes home; only this one is cleaned up.
	mine := adoptHermesSpelling(&st, home)
	managedBefore := len(mine)
	left, errs := removeManagedFiles(&st, mine)
	for _, p := range left {
		fmt.Fprintf(progress, "  left %s in place (modified after install)\n", p)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	dir := hermesPluginPathAt(home)
	dirLink, linkErr := managedPathSymlink(dir)
	if linkErr != nil {
		return linkErr
	}
	if dirLink != "" {
		if dirLink == dir {
			fmt.Fprintf(progress, "  left external plugin symlink %s in place\n", dir)
		} else {
			fmt.Fprintf(progress, "  left plugin path %s in place (%s is a symlink)\n", dir, dirLink)
		}
	} else if info, err := os.Lstat(dir); err == nil && info.IsDir() {
		// Only removes an empty directory; unrelated files keep it alive.
		_ = os.Remove(dir)
	} else if err == nil && info.Mode()&os.ModeSymlink != 0 {
		fmt.Fprintf(progress, "  left external plugin symlink %s in place\n", dir)
	}
	// Files left in place stay the user's; forget them, and keep the records
	// that belong to other homes.
	for _, p := range mine {
		delete(st.Files, p)
		delete(st.Dirs, p)
	}
	delete(st.Dirs, configPath)
	if len(st.Files) == 0 && len(st.Dirs) == 0 {
		err = removeFeatureState("hermes")
	} else {
		err = saveFeatureState("hermes", st)
		for _, other := range otherHermesConfigs(st) {
			fmt.Fprintf(progress, "  still configured elsewhere: %s (run disable with that HERMES_HOME)\n", other)
		}
	}
	if err != nil {
		return err
	}
	if len(left) == 0 && managedBefore > 0 {
		fmt.Fprintln(progress, "  removed managed Hermes plugin files")
	} else if managedBefore == 0 {
		fmt.Fprintln(progress, "  no managed Hermes plugin files needed removal")
	}
	return nil
}
