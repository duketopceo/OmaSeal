package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

//go:embed assets/sync/omaseal-sync
var tailscaleSyncScript []byte

var (
	tailscaleHostRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,252}$`)
	tailscaleRoleRE = regexp.MustCompile(`^(primary|replica)$`)
)

type tailscaleRuntime struct {
	GOOS               string
	Run                func(name string, args ...string) (stdout, stderr []byte, err error)
	LookPath           func(string) (string, error)
	IsTTY              func() bool
	Prompt             func(string) (string, error)
	Confirm            func(string) bool
	AddRecipient       func(ctx context.Context, name, pubkey string) error
	NativeStore        func() (*nativeStore, error)
	ReplicaNativeStore func() *nativeStore
	Home               func() (string, error)
}

func defaultTailscaleRuntime() *tailscaleRuntime {
	return &tailscaleRuntime{
		GOOS: runtime.GOOS,
		Run: func(name string, args ...string) ([]byte, []byte, error) {
			timeout := 30 * time.Second
			if name == "systemctl" && len(args) > 1 && (args[1] == "start" || args[1] == "restart") {
				// Waits for a oneshot sync; systemd's own deadline is shorter.
				timeout = time.Hour
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			cmd := exec.CommandContext(ctx, name, args...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			return stdout.Bytes(), stderr.Bytes(), err
		},
		LookPath: exec.LookPath,
		IsTTY:    isStdinTTY,
		Prompt:   promptLine,
		Confirm:  confirm,
		AddRecipient: func(ctx context.Context, name, pubkey string) error {
			return addStoreRecipient(ctx, name, pubkey)
		},
		NativeStore: func() (*nativeStore, error) {
			if currentStore == nil {
				if err := selectStore(); err != nil {
					return nil, err
				}
			}
			return nativeStoreForRecipients()
		},
		ReplicaNativeStore: newNativeStore,
		Home:               os.UserHomeDir,
	}
}

func tailscaleSyncFeatureDef() featureDef {
	return featureDef{
		Name:        "tailscale-sync",
		Title:       "Tailscale device sync",
		Description: "Push encrypted store.json one-way to read-only replicas",
		Usage: `omaseal features enable tailscale-sync --role primary|replica [flags]
  --role primary|replica  primary (Linux writer) or read-only replica
  --hosts HOST[,HOST]     replica SSH hosts for a primary (repeatable)
  --yes                   Never prompt; requires --role (and --hosts for primary)
  --replace-existing-store  replica: back up a store that holds items, then proceed
Replica enable prints this machine's age public key for the primary.
` + "Usage: omaseal features disable tailscale-sync",
		Status:  tailscaleSyncStatus,
		Enable:  enableTailscaleSyncFeature,
		Disable: disableTailscaleSyncFeature,
	}
}

type tailscalePaths struct {
	home        string
	script      string
	systemdDir  string
	serviceUnit string
	pathUnit    string
	timerUnit   string
	storeDir    string
	storePath   string
}

func tailscalePathsForHome(home string) tailscalePaths {
	stateBase := os.Getenv("XDG_STATE_HOME")
	if stateBase == "" {
		stateBase = filepath.Join(home, ".local", "state")
	}
	storeDir := filepath.Join(stateBase, "omaseal", "native")
	configBase := os.Getenv("XDG_CONFIG_HOME")
	if configBase == "" {
		configBase = filepath.Join(home, ".config")
	}
	systemdDir := filepath.Join(configBase, "systemd", "user")
	return tailscalePaths{
		home:        home,
		script:      filepath.Join(home, ".local", "bin", "omaseal-sync"),
		systemdDir:  systemdDir,
		serviceUnit: filepath.Join(systemdDir, "omaseal-sync.service"),
		pathUnit:    filepath.Join(systemdDir, "omaseal-sync.path"),
		timerUnit:   filepath.Join(systemdDir, "omaseal-sync.timer"),
		storeDir:    storeDir,
		storePath:   filepath.Join(storeDir, nativeStoreFile),
	}
}

func resolveTailscalePaths(rt *tailscaleRuntime) (tailscalePaths, error) {
	home, err := rt.Home()
	if err != nil {
		return tailscalePaths{}, fmt.Errorf("resolve home directory: %w", err)
	}
	if strings.TrimSpace(home) == "" {
		return tailscalePaths{}, errors.New("cannot resolve home directory")
	}
	return tailscalePathsForHome(home), nil
}

func parseTailscaleRole(raw string) (string, error) {
	role := strings.ToLower(strings.TrimSpace(raw))
	if !tailscaleRoleRE.MatchString(role) {
		return "", fmt.Errorf("invalid role %q; want primary or replica", raw)
	}
	return role, nil
}

func parseHostList(values []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		for _, token := range strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			if !tailscaleHostRE.MatchString(token) {
				return nil, fmt.Errorf("invalid replica host %q (allowed: letters, digits, . _ @ -)", token)
			}
			if !seen[token] {
				seen[token] = true
				out = append(out, token)
			}
		}
	}
	return out, nil
}

type tailscaleEnableOptions struct {
	role       string
	hostValues []string
	yes        bool
	// replaceStore lets replica setup proceed on a store that holds items,
	// after backing it up.
	replaceStore bool
}

func parseTailscaleEnableFlags(args []string) (opt tailscaleEnableOptions, err error) {
	var role string
	var hostValues []string
	var yes, replaceStore bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--yes" || a == "-y":
			yes = true
		case a == "--replace-existing-store":
			replaceStore = true
		case a == "--role":
			if i+1 >= len(args) {
				return opt, errors.New("--role requires primary or replica")
			}
			i++
			if role != "" {
				return opt, errors.New("--role may only be given once")
			}
			role = args[i]
		case strings.HasPrefix(a, "--role="):
			if role != "" {
				return opt, errors.New("--role may only be given once")
			}
			role = strings.TrimPrefix(a, "--role=")
		case a == "--hosts":
			if i+1 >= len(args) {
				return opt, errors.New("--hosts requires a host or comma-separated hosts")
			}
			i++
			hostValues = append(hostValues, args[i])
		case strings.HasPrefix(a, "--hosts="):
			hostValues = append(hostValues, strings.TrimPrefix(a, "--hosts="))
		case a == "-h" || a == "--help":
			return opt, errors.New("usage: omaseal features enable tailscale-sync --role primary|replica [--hosts HOST[,HOST]] [--yes] [--replace-existing-store]")
		default:
			return opt, fmt.Errorf("unknown flag %q", a)
		}
	}
	if role != "" {
		role, err = parseTailscaleRole(role)
		if err != nil {
			return opt, err
		}
	}
	return tailscaleEnableOptions{role: role, hostValues: hostValues, yes: yes, replaceStore: replaceStore}, nil
}

func enableTailscaleSyncFeature(args []string, progress io.Writer) error {
	return enableTailscaleSyncWithRuntime(defaultTailscaleRuntime(), args, progress)
}

func enableTailscaleSyncWithRuntime(rt *tailscaleRuntime, args []string, progress io.Writer) error {
	opt, err := parseTailscaleEnableFlags(args)
	if err != nil {
		return err
	}
	role, hostValues, yes := opt.role, opt.hostValues, opt.yes
	hosts, err := parseHostList(hostValues)
	if err != nil {
		return err
	}
	if role == "" {
		if yes {
			return errors.New("--role is required with --yes (primary or replica)")
		}
		if !rt.IsTTY() {
			return errors.New("--role is required when not running in a terminal (primary or replica)")
		}
		raw, err := rt.Prompt("Role (primary=Linux writer, replica=read-only) [primary/replica]: ")
		if err != nil {
			return fmt.Errorf("read role: %w", err)
		}
		role, err = parseTailscaleRole(raw)
		if err != nil {
			return err
		}
	}
	switch role {
	case "replica":
		if rt.GOOS != "linux" && rt.GOOS != "darwin" {
			return fmt.Errorf("tailscale-sync replica is unsupported on %s; supported: Linux, macOS", rt.GOOS)
		}
		if len(hosts) > 0 {
			return errors.New("a replica does not accept --hosts; pass this replica's public key to the primary")
		}
		return enableTailscaleReplica(rt, opt.replaceStore, progress)
	case "primary":
		if opt.replaceStore {
			return errors.New("--replace-existing-store applies to --role replica only")
		}
		if rt.GOOS != "linux" {
			return fmt.Errorf("tailscale-sync primary is supported on Linux only (got %s); the sync script needs bash 4; use --role replica on macOS", rt.GOOS)
		}
		return enableTailscalePrimary(rt, hosts, yes, progress)
	default:
		return fmt.Errorf("unsupported role %q", role)
	}
}

func enableTailscaleReplica(rt *tailscaleRuntime, replaceStore bool, progress io.Writer) (retErr error) {
	lock, err := acquireFeatureOperationLock("tailscale-sync")
	if err != nil {
		return err
	}
	defer closeFeatureOperationLock(lock, &retErr)
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	st, err := loadFeatureState("tailscale-sync")
	if err != nil {
		return err
	}
	if err := refuseReplicaOverPrimary(cfg, st); err != nil {
		return err
	}
	ns := rt.ReplicaNativeStore()
	if ns == nil {
		return errors.New("cannot open native replica store")
	}
	ns.replica = true
	// A replica always keeps its identity in identity.age, never the OS keyring.
	ns.ids = fileIdentityHolder{dir: ns.dir}
	// A replica reads identity.age only. With the identity elsewhere (the
	// login Keychain), setup would make a new one and the old store and its
	// backup could not be opened with it.
	if err := refuseIdentityOutsideFile(ns, cfg); err != nil {
		return err
	}
	// Once this machine is a replica, the primary's pushes replace store.json.
	// Refuse before anything changes, including creating an identity.
	// OMASEAL_REPLICA alone does not count: the store may never have been a
	// replica, and it would otherwise be replaced with no check or backup.
	alreadyReplica := isConfiguredReplica(cfg)
	if !alreadyReplica && !replaceStore {
		if err := refuseStoreWithItems(ns); err != nil {
			return err
		}
	}
	var pub string
	if rt.IsTTY() {
		if err := ns.ensureInit(); err != nil {
			return fmt.Errorf("initialize replica identity: %w", err)
		}
		pub, err = ns.localPubString()
		if err != nil {
			return err
		}
	} else {
		identityPath := filepath.Join(ns.dir, nativeIdentityFile)
		if _, err := os.Stat(identityPath); err != nil {
			return fmt.Errorf("replica identity not initialized at %s; run this command in a terminal to create it", identityPath)
		}
		raw, err := os.ReadFile(filepath.Join(ns.dir, nativePubFile))
		if err != nil {
			return fmt.Errorf("read replica public key: %w", err)
		}
		parsed, err := validateRecipientPubkey(string(raw))
		if err != nil {
			return fmt.Errorf("replica public key is invalid: %w", err)
		}
		pub = parsed.String()
	}
	// Held until replica mode is saved, so no write lands between the backup
	// and the switch.
	if err := os.MkdirAll(ns.dir, 0o700); err != nil {
		return err
	}
	storeLock, err := os.OpenFile(filepath.Join(ns.dir, nativeLockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer storeLock.Close()
	if err := lockFile(storeLock, lockExclusive); err != nil {
		return err
	}
	defer unlockFile(storeLock)
	// A prompt may have come between the first read and the lock. Read again,
	// so a change made meanwhile is kept and the checks apply to it.
	if cfg, err = loadConfig(); err != nil {
		return err
	}
	if err := refuseReplicaOverPrimary(cfg, st); err != nil {
		return err
	}
	if err := refuseIdentityOutsideFile(ns, cfg); err != nil {
		return err
	}
	alreadyReplica = isConfiguredReplica(cfg)
	if !alreadyReplica {
		if !replaceStore {
			if err := refuseStoreWithItems(ns); err != nil {
				return err
			}
		} else if err := backupStoreBeforeReplica(ns, progress); err != nil {
			return err
		}
	}
	if st.ReplicaBefore == nil {
		prior := cfg.Replica
		st.ReplicaBefore = &prior
	}
	original := cfg
	cfg.Replica = true
	cfg.TailscaleSync = &tailscaleSyncConfig{Role: "replica"}
	if err := saveConfig(cfg); err != nil {
		return err
	}
	if err := saveFeatureState("tailscale-sync", st); err != nil {
		// Leave no half-enabled config behind if state could not be saved.
		_ = saveConfig(original)
		return fmt.Errorf("save feature state: %w", err)
	}
	fmt.Fprintf(progress, "  enabled read-only replica mode in %s\n", omasealConfigPath())
	fmt.Fprintf(progress, "  public recipient key: %s\n", pub)
	fmt.Fprintln(progress, "  add it on the primary: omaseal recipients add <key> --name <this-host>")
	fmt.Fprintln(progress, "  or run primary setup with this host in --hosts")
	return nil
}

func refuseReplicaOverPrimary(cfg omasealConfig, st featureOwnedState) error {
	if (cfg.TailscaleSync != nil && cfg.TailscaleSync.Role == "primary") || len(st.Files) > 0 {
		return errors.New("tailscale-sync primary is still configured; run `omaseal features disable tailscale-sync` before switching to replica")
	}
	return nil
}

func isConfiguredReplica(cfg omasealConfig) bool {
	return cfg.Replica || (cfg.TailscaleSync != nil && cfg.TailscaleSync.Role == "replica")
}

func refuseIdentityOutsideFile(ns *nativeStore, cfg omasealConfig) error {
	exists := func(name string) (bool, error) {
		_, err := os.Lstat(filepath.Join(ns.dir, name))
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	if ok, err := exists(nativeIdentityFile); ok || err != nil {
		return err
	}
	used, err := exists(nativePubFile)
	if err == nil && !used && cfg.Backend == "keychain" {
		used, err = exists(nativeStoreFile)
	}
	if err != nil || !used {
		return err
	}
	return fmt.Errorf("%s holds a store whose identity is not in %s (the keychain backend keeps it in the login Keychain); a replica needs %s, and making a new one would leave the store unreadable. Nothing was changed. Save what you need, move %s aside and run setup again", ns.dir, nativeIdentityFile, nativeIdentityFile, ns.dir)
}

// withStoreLock runs fn holding store.lock, which every load-then-save of
// config.json needs. It is not reentrant: fn must not write the store, and no
// prompt, ssh or systemctl belongs inside it.
func withStoreLock(storeDir string, fn func() error) error {
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(storeDir, nativeLockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockFile(lock, lockExclusive); err != nil {
		return err
	}
	defer unlockFile(lock)
	return fn()
}

// refuseStoreWithItems fails when store.json holds items, or cannot be read
// well enough to tell.
func refuseStoreWithItems(ns *nativeStore) error {
	const retry = "re-run with --replace-existing-store to save a private backup and continue"
	path := filepath.Join(ns.dir, nativeStoreFile)
	d, err := ns.read()
	if err != nil {
		return fmt.Errorf("cannot read %s, which the primary's first push would replace: %w; %s", path, err, retry)
	}
	if len(d.Items) > 0 {
		return fmt.Errorf("%s holds %d item(s) and the primary's first push would replace it; nothing was changed. Move them to the primary first, or %s", path, len(d.Items), retry)
	}
	return nil
}

func backupStoreBeforeReplica(ns *nativeStore, progress io.Writer) error {
	path := filepath.Join(ns.dir, nativeStoreFile)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	backup, err := writeBackupCopy(path, "before-replica", raw, 0o600)
	if err != nil {
		return err
	}
	fmt.Fprintf(progress, "  backed up the existing store to %s\n", backup)
	fmt.Fprintln(progress, "  keep this machine's identity: the backup is encrypted to it")
	return nil
}

type tailscaleUnitFile struct {
	path string
	data []byte
	mode os.FileMode
}

func systemdEscape(s string) string {
	return strings.ReplaceAll(s, "%", "%%")
}

func systemdArg(s string) string {
	esc := systemdEscape(s)
	if strings.ContainsAny(esc, " \t\"'\\") {
		return strconv.Quote(esc)
	}
	return esc
}

func systemdEnvironment(key, value string) string {
	assignment := key + "=" + systemdEscape(value)
	if strings.ContainsAny(assignment, " \t\"'\\") {
		return "Environment=" + strconv.Quote(assignment)
	}
	return "Environment=" + assignment
}

func tailscaleServiceUnit(hosts []string, paths tailscalePaths) []byte {
	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=OmaSeal native store replica sync\n")
	b.WriteString("Documentation=https://github.com/duketopceo/OmaSeal\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=oneshot\n")
	b.WriteString(systemdEnvironment("OMASEAL_REPLICA_HOSTS", strings.Join(hosts, ",")) + "\n")
	b.WriteString(systemdEnvironment("OMASEAL_STORE", paths.storePath) + "\n")
	b.WriteString("ExecStart=" + systemdArg(paths.script) + "\n")
	b.WriteString("# Do not hang a user session if Tailscale SSH is down; the timer retries.\n")
	// Hosts sync one at a time; unreachable ones must not use up the time for
	// those after them.
	fmt.Fprintf(&b, "TimeoutStartSec=%d\n", 60+45*len(hosts))
	return []byte(b.String())
}

func tailscalePathUnit(paths tailscalePaths) []byte {
	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Watch OmaSeal native store for replica sync\n")
	b.WriteString("Documentation=https://github.com/duketopceo/OmaSeal\n\n")
	b.WriteString("[Path]\n")
	b.WriteString("PathChanged=" + systemdEscape(paths.storeDir) + "\n")
	b.WriteString("PathModified=" + systemdEscape(paths.storePath) + "\n")
	b.WriteString("Unit=omaseal-sync.service\n")
	b.WriteString("MakeDirectory=false\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return []byte(b.String())
}

func tailscaleTimerUnit() []byte {
	return []byte(`[Unit]
Description=Hourly backstop for OmaSeal replica sync
Documentation=https://github.com/duketopceo/OmaSeal

[Timer]
OnCalendar=hourly
Persistent=true
AccuracySec=5min
Unit=omaseal-sync.service

[Install]
WantedBy=timers.target
`)
}

func tailscaleManagedFiles(hosts []string, paths tailscalePaths) []tailscaleUnitFile {
	return []tailscaleUnitFile{
		{path: paths.script, data: tailscaleSyncScript, mode: 0o755},
		{path: paths.serviceUnit, data: tailscaleServiceUnit(hosts, paths), mode: 0o644},
		{path: paths.pathUnit, data: tailscalePathUnit(paths), mode: 0o644},
		{path: paths.timerUnit, data: tailscaleTimerUnit(), mode: 0o644},
	}
}

func requireTool(rt *tailscaleRuntime, name, role string) error {
	if _, err := rt.LookPath(name); err != nil {
		return fmt.Errorf("tailscale-sync %s requires %s on PATH", role, name)
	}
	return nil
}

func enableTailscalePrimary(rt *tailscaleRuntime, hosts []string, yes bool, progress io.Writer) (retErr error) {
	lock, err := acquireFeatureOperationLock("tailscale-sync")
	if err != nil {
		return err
	}
	defer closeFeatureOperationLock(lock, &retErr)
	ns, err := rt.NativeStore()
	if err != nil {
		return err
	}
	if ns.replica {
		return errors.New("primary requires a writable native store; this machine is in replica mode")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if cfg.Replica {
		return errors.New("primary cannot be enabled while replica mode is configured; disable the replica feature first")
	}
	for _, tool := range []string{"ssh", "scp", "python3", "systemctl"} {
		if err := requireTool(rt, tool, "primary"); err != nil {
			return err
		}
	}
	if len(hosts) == 0 {
		if !rt.IsTTY() || yes {
			return errors.New("primary setup needs at least one replica host: pass --hosts HOST[,HOST]")
		}
		hosts, err = choosePrimaryHosts(rt, progress)
		if err != nil {
			return err
		}
	}
	paths, err := resolveTailscalePaths(rt)
	if err != nil {
		return err
	}
	// These are written into unit files, where a newline starts a new line.
	for _, path := range []string{paths.script, paths.storePath, paths.systemdDir} {
		if strings.IndexFunc(path, unicode.IsControl) >= 0 {
			return fmt.Errorf("path %q contains a control character; fix HOME, XDG_STATE_HOME or XDG_CONFIG_HOME", path)
		}
	}
	// Validate every local target before registering recipients, so a
	// pre-existing unmanaged unit or script cannot leave half-paired state.
	st, err := loadFeatureState("tailscale-sync")
	if err != nil {
		return err
	}
	files := tailscaleManagedFiles(hosts, paths)
	hostPayloads := map[string][]byte{}
	for _, f := range files {
		if err := validateManagedTarget(st, f.path, f.data, true); err != nil {
			return err
		}
		hostPayloads[f.path] = f.data
	}

	localPub := ""
	if raw, err := os.ReadFile(filepath.Join(ns.dir, nativePubFile)); err == nil {
		if parsed, err := validateRecipientPubkey(string(raw)); err == nil {
			localPub = parsed.String()
		}
	}
	pairs, err := preflightReplicaHosts(rt, hosts, localPub)
	if err != nil {
		return err
	}
	if err := ns.loadExtra(); err != nil {
		return err
	}
	toAdd, err := planRecipientAdds(pairs, ns.committedRecipients(), cfg.Recipients)
	if err != nil {
		return err
	}
	for _, p := range pairs {
		skip := true
		for _, a := range toAdd {
			if a.Host == p.Host {
				skip = false
			}
		}
		if skip {
			fmt.Fprintf(progress, "  %s already registered as %s, key %s\n", p.Host, p.Name, p.Pubkey)
		} else {
			fmt.Fprintf(progress, "  preflight ok: %s (%s, read-only replica), key %s\n", p.Host, p.Name, p.Pubkey)
			fmt.Fprintf(progress, "    compare it with `omaseal recipients local` on %s\n", p.Host)
		}
	}
	var added, failures []string
	for _, p := range toAdd {
		if err := rt.AddRecipient(context.Background(), p.Name, p.Pubkey); err != nil {
			failures = append(failures, fmt.Sprintf("%s (%s): %v", p.Host, p.Name, err))
			continue
		}
		added = append(added, p.Name)
		fmt.Fprintf(progress, "  registered recipient %s for %s\n", p.Name, p.Host)
	}
	if len(failures) > 0 {
		msg := "recipient registration failed: " + strings.Join(failures, "; ")
		if len(added) > 0 {
			msg += " (registered before failure: " + strings.Join(added, ", ") + ")"
		}
		return errors.New(msg)
	}
	// addStoreRecipient rewrites config.json with the new committed recipient
	// set. Reload so saving feature intent cannot revert that recipient state,
	// and hold store.lock so nothing changes it before the save.
	var previousHosts []string
	if err := withStoreLock(paths.storeDir, func() error {
		freshCfg, err := loadConfig()
		if err != nil {
			return err
		}
		if freshCfg.Replica {
			return errors.New("primary cannot be enabled while replica mode is configured; disable the replica feature first")
		}
		cfg = freshCfg
		if st.ReplicaBefore == nil {
			prior := cfg.Replica
			st.ReplicaBefore = &prior
		}
		snapshots := make([]managedFileSnapshot, 0, len(files))
		for _, f := range files {
			if err := validateManagedTarget(st, f.path, f.data, true); err != nil {
				return err
			}
			snap, err := snapshotManagedFile(f.path)
			if err != nil {
				return err
			}
			snap.Installed = f.data
			snapshots = append(snapshots, snap)
		}
		for i, f := range files {
			if err := writeManagedFile(&st, f.path, f.data, f.mode, true); err != nil {
				// Writes are atomic, so only the earlier files changed.
				return errors.Join(err, restoreManagedFileSnapshots(snapshots[:i]))
			}
		}
		if err := saveFeatureState("tailscale-sync", st); err != nil {
			saveErr := fmt.Errorf("save feature state: %w", err)
			if restoreErr := restoreManagedFileSnapshots(snapshots); restoreErr != nil {
				return errors.Join(saveErr, fmt.Errorf("roll back managed files: %w", restoreErr))
			}
			return saveErr
		}
		if cfg.TailscaleSync != nil && cfg.TailscaleSync.Role == "primary" {
			previousHosts = cfg.TailscaleSync.Hosts
		}
		cfg.TailscaleSync = &tailscaleSyncConfig{Role: "primary", Hosts: append([]string{}, hosts...)}
		if err := saveConfig(cfg); err != nil {
			return fmt.Errorf("save config: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"--user", "daemon-reload"},
		{"--user", "enable", "--now", "omaseal-sync.path"},
		{"--user", "enable", "--now", "omaseal-sync.timer"},
	} {
		if _, _, err := rt.Run("systemctl", args...); err != nil {
			return fmt.Errorf("systemctl %s failed: %w; files are installed, re-run `omaseal features enable tailscale-sync --role primary --hosts %s` or check `omaseal features status tailscale-sync`", strings.Join(args, " "), err, strings.Join(hosts, ","))
		}
	}
	// Registering recipients changed the store before the watcher existed, so
	// push once now instead of waiting for the next change or timer. restart,
	// not start: a run already in progress still has the old host list, and
	// start would only join it.
	if _, _, err := rt.Run("systemctl", "--user", "restart", "omaseal-sync.service"); err != nil {
		return fmt.Errorf("initial sync failed: %w; units are installed and the timer will retry. Check `journalctl --user -u omaseal-sync.service`, then run `systemctl --user start omaseal-sync.service`", err)
	}
	fmt.Fprintf(progress, "  installed sync script at %s\n", paths.script)
	fmt.Fprintf(progress, "  installed and enabled systemd user units in %s\n", paths.systemdDir)
	fmt.Fprintf(progress, "  primary sync configured for %s\n", strings.Join(hosts, ", "))
	reportDroppedHosts(progress, previousHosts, hosts, cfg.Recipients)
	return nil
}

// reportDroppedHosts names recipients that are no longer synced but can
// still decrypt every secret.
func reportDroppedHosts(progress io.Writer, previous, current []string, recipients []namedRecipient) {
	kept := map[string]bool{}
	for _, h := range current {
		kept[hostRecipientName(h)] = true
	}
	for _, h := range previous {
		name := hostRecipientName(h)
		if kept[name] {
			continue
		}
		for _, r := range recipients {
			if r.Name == name {
				fmt.Fprintf(progress, "  %s is no longer synced but can still decrypt; remove it with: omaseal recipients rm %s\n", h, name)
				break
			}
		}
	}
}

type tailscalePeer struct {
	HostName     string   `json:"HostName"`
	DNSName      string   `json:"DNSName"`
	Online       bool     `json:"Online"`
	TailscaleIPs []string `json:"TailscaleIPs"`
}

type tailscaleStatusDoc struct {
	Self struct {
		HostName     string   `json:"HostName"`
		DNSName      string   `json:"DNSName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
	} `json:"Self"`
	Peer map[string]tailscalePeer `json:"Peer"`
}

type tailscalePeerChoice struct {
	Host string
	Name string
}

// tailscalePeerHost names a peer by the MagicDNS name Tailscale assigned,
// which is unique. HostName is whatever the peer reports about itself.
func tailscalePeerHost(p tailscalePeer) string {
	dns := strings.TrimSuffix(strings.TrimSpace(p.DNSName), ".")
	if i := strings.IndexByte(dns, '.'); i > 0 {
		dns = dns[:i]
	}
	if dns != "" {
		return dns
	}
	return strings.TrimSpace(p.HostName)
}

func onlineTailscalePeers(data []byte) ([]tailscalePeerChoice, error) {
	var doc tailscaleStatusDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse tailscale status: %w", err)
	}
	seen := map[string]bool{}
	out := []tailscalePeerChoice{}
	for _, p := range doc.Peer {
		if !p.Online {
			continue
		}
		host := tailscalePeerHost(p)
		if host == "" || !tailscaleHostRE.MatchString(host) || seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, tailscalePeerChoice{Host: host, Name: host})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out, nil
}

func choosePrimaryHosts(rt *tailscaleRuntime, progress io.Writer) ([]string, error) {
	var peers []tailscalePeerChoice
	if _, err := rt.LookPath("tailscale"); err == nil {
		stdout, stderr, err := rt.Run("tailscale", "status", "--json")
		if err == nil {
			peers, err = onlineTailscalePeers(stdout)
			if err != nil {
				fmt.Fprintf(progress, "  %v\n", err)
			}
		} else {
			fmt.Fprintf(progress, "  tailscale status unavailable: %s\n", strings.TrimSpace(string(stderr)))
		}
	}
	if len(peers) > 0 {
		fmt.Fprintln(progress, "  Online Tailscale peers:")
		for i, p := range peers {
			fmt.Fprintf(progress, "    %d) %s\n", i+1, p.Host)
		}
		raw, err := rt.Prompt("Select replica hosts by number or hostname (comma/space separated): ")
		if err != nil {
			return nil, fmt.Errorf("read host selection: %w", err)
		}
		selected := []string{}
		seen := map[string]bool{}
		for _, token := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			host := token
			if n, err := strconv.Atoi(token); err == nil {
				if n < 1 || n > len(peers) {
					return nil, fmt.Errorf("selection %d is not a listed peer", n)
				}
				host = peers[n-1].Host
			} else {
				matched := ""
				for _, p := range peers {
					if strings.EqualFold(p.Host, token) {
						matched = p.Host
						break
					}
				}
				if matched != "" {
					host = matched
				}
			}
			if !tailscaleHostRE.MatchString(host) {
				return nil, fmt.Errorf("invalid replica host %q", token)
			}
			if !seen[host] {
				seen[host] = true
				selected = append(selected, host)
			}
		}
		if len(selected) == 0 {
			return nil, errors.New("no replica hosts selected")
		}
		if !rt.Confirm("Configure primary sync for " + strings.Join(selected, ", ") + "?") {
			return nil, errors.New("cancelled; no changes made")
		}
		return selected, nil
	}
	raw, err := rt.Prompt("Replica SSH hosts (comma separated): ")
	if err != nil {
		return nil, fmt.Errorf("read replica hosts: %w", err)
	}
	hosts, err := parseHostList([]string{raw})
	if err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		return nil, errors.New("at least one replica host is required")
	}
	if !rt.Confirm("Configure primary sync for " + strings.Join(hosts, ", ") + "?") {
		return nil, errors.New("cancelled; no changes made")
	}
	return hosts, nil
}

// tailscaleSSHOptions pins the settings a user's ssh_config must not loosen:
// no prompts, no unknown host keys, and nothing forwarded to the replica.
// Keep in step with assets/sync/omaseal-sync.
func tailscaleSSHOptions() []string {
	return []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
	}
}

func sshHostKeyHint(host, stderr string) string {
	switch {
	case strings.Contains(stderr, "REMOTE HOST IDENTIFICATION HAS CHANGED"):
		return "the host key for " + host + " changed. Find out why before removing the old key with `ssh-keygen -R`."
	case strings.Contains(stderr, "Host key verification failed"):
		return "the host key for " + host + " is not in known_hosts. Run `ssh " + host + "` once in a terminal and accept it only if the fingerprint is right: for OpenSSH, the one `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` prints on that machine; for Tailscale SSH, one of the keys under `sshHostKeys` for that machine in `tailscale status --json` here."
	}
	return ""
}

type replicaHostPair struct {
	Host   string
	Name   string
	Pubkey string
}

type remoteRecipientsDoc struct {
	Local      string           `json:"local"`
	Replica    bool             `json:"replica"`
	Recipients []namedRecipient `json:"recipients"`
}

func hostRecipientName(host string) string {
	name := host
	if i := strings.LastIndex(name, "@"); i >= 0 {
		name = name[i+1:]
	}
	return name
}

func preflightReplicaHosts(rt *tailscaleRuntime, hosts []string, localPub string) ([]replicaHostPair, error) {
	pairs := make([]replicaHostPair, 0, len(hosts))
	names := map[string]string{}
	keys := map[string]string{}
	for _, host := range hosts {
		args := append(tailscaleSSHOptions(), "-o", "ConnectTimeout=10", host, "omaseal", "recipients", "list", "--json")
		stdout, stderr, err := rt.Run("ssh", args...)
		if err != nil {
			msg := strings.TrimSpace(printableOnly(string(stderr)))
			if msg == "" {
				msg = err.Error()
			}
			if hint := sshHostKeyHint(host, msg); hint != "" {
				msg += "\n  " + hint
			}
			return nil, fmt.Errorf("preflight %s: ssh failed: %s", host, msg)
		}
		var doc remoteRecipientsDoc
		if err := json.Unmarshal(stdout, &doc); err != nil {
			return nil, fmt.Errorf("preflight %s: invalid omaseal recipients JSON: %w", host, err)
		}
		if !doc.Replica {
			return nil, fmt.Errorf("preflight %s: machine is not a read-only replica; run `omaseal features enable tailscale-sync --role replica` there first", host)
		}
		parsed, err := validateRecipientPubkey(doc.Local)
		if err != nil {
			return nil, fmt.Errorf("preflight %s: invalid replica public key: %s", host, printableOnly(err.Error()))
		}
		pub := parsed.String()
		if localPub != "" && pub == localPub {
			return nil, fmt.Errorf("preflight %s: replica reports the primary's own public key; it may have copied identity files instead of a fresh replica identity", host)
		}
		name := hostRecipientName(host)
		if err := validateRecipientName(name); err != nil {
			return nil, fmt.Errorf("preflight %s: hostname %q cannot be a recipient name: %w", host, name, err)
		}
		if prev, ok := names[name]; ok && prev != pub {
			return nil, fmt.Errorf("preflight: %s and %s share recipient name %s", prev, host, name)
		}
		if prevHost, ok := keys[pub]; ok && prevHost != host {
			return nil, fmt.Errorf("preflight: %s and %s report the same public key; each replica needs its own identity", prevHost, host)
		}
		names[name] = host
		keys[pub] = host
		pairs = append(pairs, replicaHostPair{Host: host, Name: name, Pubkey: pub})
	}
	return pairs, nil
}

func planRecipientAdds(pairs []replicaHostPair, committed, cfgRecipients []namedRecipient) ([]replicaHostPair, error) {
	byName := map[string]string{}
	byKey := map[string]string{}
	for _, list := range [][]namedRecipient{committed, cfgRecipients} {
		for _, r := range list {
			pub := strings.TrimSpace(r.Pubkey)
			if parsed, err := validateRecipientPubkey(pub); err == nil {
				pub = parsed.String()
			}
			if prev, ok := byName[r.Name]; ok && prev != pub {
				return nil, fmt.Errorf("existing recipient %q has conflicting public keys; resolve it before pairing", r.Name)
			}
			if prev, ok := byKey[pub]; ok && prev != r.Name {
				return nil, fmt.Errorf("existing recipient key %s is used by both %q and %q; resolve it before pairing", pub, prev, r.Name)
			}
			byName[r.Name] = pub
			byKey[pub] = r.Name
		}
	}
	committedExact := map[string]string{}
	for _, r := range committed {
		pub := strings.TrimSpace(r.Pubkey)
		if parsed, err := validateRecipientPubkey(pub); err == nil {
			pub = parsed.String()
		}
		committedExact[r.Name] = pub
	}
	var toAdd []replicaHostPair
	for _, p := range pairs {
		if pub, ok := byName[p.Name]; ok && pub != p.Pubkey {
			return nil, fmt.Errorf("recipient name %q is already registered with a different public key", p.Name)
		}
		if name, ok := byKey[p.Pubkey]; ok && name != p.Name {
			return nil, fmt.Errorf("replica %s public key is already registered under recipient name %q", p.Host, name)
		}
		if pub, ok := committedExact[p.Name]; ok && pub == p.Pubkey {
			continue
		}
		toAdd = append(toAdd, p)
	}
	return toAdd, nil
}

func tailscaleSyncStatus(detailed bool) featureStatus {
	return tailscaleSyncStatusWithRuntime(defaultTailscaleRuntime(), detailed)
}

func tailscaleSyncStatusWithRuntime(rt *tailscaleRuntime, detailed bool) featureStatus {
	out := featureStatus{Name: "tailscale-sync", Title: "Tailscale device sync", State: "disabled", Enabled: false}
	add := func(name string, ok bool, detail string) {
		if detailed {
			out.Checks = append(out.Checks, featureCheck{Name: name, OK: ok, Detail: detail})
		}
	}
	cfg, err := loadConfig()
	if err != nil {
		out.State = "degraded"
		out.Summary = fmt.Sprintf("cannot read config: %v", err)
		add("config", false, out.Summary)
		return out
	}
	paths, pathErr := resolveTailscalePaths(rt)
	role := ""
	if cfg.TailscaleSync != nil {
		role = cfg.TailscaleSync.Role
	}
	add("role", role == "primary" || role == "replica", orText(role, "none"))
	replicaOn := replicaEnabled(cfg)
	add("replica-flag", role != "primary" || !replicaOn, func() string {
		if replicaOn {
			return "replica mode is on"
		}
		return "replica mode is off"
	}())
	if pathErr != nil {
		out.State = "degraded"
		out.Summary = pathErr.Error()
		add("home", false, pathErr.Error())
		return out
	}
	if role == "" {
		out.Summary = "not configured (run `omaseal features enable tailscale-sync --role primary|replica`)"
		return out
	}
	st := mustFeatureState("tailscale-sync")
	switch role {
	case "replica":
		out.Enabled = true
		identityOK, identityDetail := tailscaleReplicaIdentity(paths)
		add("identity", identityOK, identityDetail)
		if detailed {
			add("tailscale", toolAvailable(rt, "tailscale"), toolDetail(rt, "tailscale"))
			add("ssh", toolAvailable(rt, "ssh"), toolDetail(rt, "ssh"))
			add("python3", toolAvailable(rt, "python3"), toolDetail(rt, "python3"))
		}
		if replicaOn && identityOK {
			out.State = "enabled"
			out.Summary = "replica (read-only); public key " + identityDetail
		} else {
			out.State = "degraded"
			reasons := []string{}
			if !replicaOn {
				reasons = append(reasons, "replica flag is off")
			}
			if !identityOK {
				reasons = append(reasons, "identity missing")
			}
			out.Summary = "degraded: " + strings.Join(reasons, ", ")
		}
	case "primary":
		out.Enabled = true
		hosts := []string{}
		if cfg.TailscaleSync != nil {
			hosts = cfg.TailscaleSync.Hosts
		}
		hostsOK := len(hosts) > 0
		add("hosts", hostsOK, func() string {
			if hostsOK {
				return strings.Join(hosts, ", ")
			}
			return "no replica hosts configured"
		}())
		scriptOK, scriptDetail := managedFileStatus(paths.script, tailscaleSyncScript, st)
		serviceData := tailscaleServiceUnit(hosts, paths)
		serviceOK, serviceDetail := managedFileStatus(paths.serviceUnit, serviceData, st)
		pathOK, pathDetail := managedFileStatus(paths.pathUnit, tailscalePathUnit(paths), st)
		timerOK, timerDetail := managedFileStatus(paths.timerUnit, tailscaleTimerUnit(), st)
		add("sync-script", scriptOK, scriptDetail)
		add("service-unit", serviceOK, serviceDetail)
		add("path-unit", pathOK, pathDetail)
		add("timer-unit", timerOK, timerDetail)
		requiredOK := true
		reasons := []string{}
		if !hostsOK {
			requiredOK = false
			reasons = append(reasons, "no hosts")
		}
		if replicaOn {
			requiredOK = false
			reasons = append(reasons, "replica mode is on")
		}
		if !scriptOK || !serviceOK || !pathOK || !timerOK {
			requiredOK = false
			reasons = append(reasons, "sync files need attention")
		}
		if detailed {
			serviceHealth := true
			healthDetail := "omaseal-sync.path and omaseal-sync.timer active"
			workersOK := true
			if _, err := rt.LookPath("systemctl"); err != nil {
				serviceHealth = false
				workersOK = false
				healthDetail = "systemctl not found on PATH"
			} else {
				pOK, pDetail := tailscaleUnitActive(rt, "omaseal-sync.path")
				tOK, tDetail := tailscaleUnitActive(rt, "omaseal-sync.timer")
				wOK, wDetail := tailscaleWorkerHealth(rt)
				serviceHealth = pOK && tOK
				workersOK = wOK
				healthDetail = pDetail + "; " + tDetail + "; " + wDetail
			}
			add("service-health", serviceHealth && workersOK, healthDetail)
			if !serviceHealth {
				requiredOK = false
				reasons = append(reasons, "sync service is not active")
			}
			if !workersOK {
				requiredOK = false
				reasons = append(reasons, "sync worker service has failed")
			}
			for _, tool := range []string{"tailscale", "ssh", "scp", "python3", "systemctl"} {
				ok := toolAvailable(rt, tool)
				add(tool, ok, toolDetail(rt, tool))
				if tool != "tailscale" && !ok {
					requiredOK = false
					reasons = append(reasons, tool+" unavailable")
				}
			}
		}
		if requiredOK {
			out.State = "enabled"
			out.Summary = fmt.Sprintf("primary for %d host(s): %s", len(hosts), strings.Join(hosts, ", "))
		} else {
			out.State = "degraded"
			out.Summary = "degraded: " + strings.Join(reasons, ", ")
		}
	default:
		out.State = "degraded"
		out.Summary = fmt.Sprintf("unknown role %q", role)
	}
	return out
}

func orText(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func tailscaleReplicaIdentity(paths tailscalePaths) (bool, string) {
	raw, err := os.ReadFile(filepath.Join(paths.storeDir, nativePubFile))
	if err != nil {
		return false, "native identity not initialized"
	}
	parsed, err := validateRecipientPubkey(string(raw))
	if err != nil {
		return false, "public key unreadable"
	}
	if _, err := os.Stat(filepath.Join(paths.storeDir, nativeIdentityFile)); err != nil {
		return false, "identity.age missing"
	}
	return true, parsed.String()
}

func managedFileStatus(path string, expected []byte, st featureOwnedState) (bool, string) {
	link, err := managedPathSymlink(path)
	if err != nil {
		return false, fmt.Sprintf("cannot inspect: %v", err)
	}
	if link != "" {
		return false, fmt.Sprintf("traverses symlink %s (left untouched)", link)
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, "not installed"
	}
	if err != nil {
		return false, fmt.Sprintf("cannot read: %v", err)
	}
	hash, owned := st.Files[path]
	if !owned {
		return false, "present but not managed by OmaSeal"
	}
	if bytesSHA256(raw) != hash {
		return false, "modified after install (left untouched)"
	}
	if bytesSHA256(raw) != bytesSHA256(expected) {
		return false, "outdated managed file; re-run enable"
	}
	return true, "installed"
}

func tailscaleUnitActive(rt *tailscaleRuntime, unit string) (bool, string) {
	stdout, stderr, err := rt.Run("systemctl", "--user", "is-active", unit)
	status := strings.TrimSpace(string(stdout))
	if status == "" {
		status = strings.TrimSpace(string(stderr))
	}
	if status == "active" {
		return true, unit + " active"
	}
	if status == "" && err != nil {
		status = err.Error()
	}
	if status == "" {
		status = "inactive"
	}
	return false, unit + " " + status
}

// tailscaleUnitRunning reports whether systemd still has a unit doing work.
// Unlike `stop`, `show` succeeds for units that are not loaded.
func tailscaleUnitRunning(rt *tailscaleRuntime, unit string) (bool, error) {
	stdout, _, err := rt.Run("systemctl", "--user", "show", unit, "--property=ActiveState")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(stdout), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && k == "ActiveState" {
			return v != "inactive" && v != "failed", nil
		}
	}
	return false, errors.New("systemctl show returned no ActiveState")
}

func tailscaleWorkerHealth(rt *tailscaleRuntime) (bool, string) {
	stdout, stderr, err := rt.Run("systemctl", "--user", "show", "omaseal-sync.service",
		"--property=LoadState", "--property=ActiveState", "--property=Result", "--property=ExecMainStatus")
	if err != nil {
		detail := strings.TrimSpace(string(stderr))
		if detail == "" {
			detail = err.Error()
		}
		return false, "omaseal-sync.service health check failed: " + detail
	}
	props := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(stdout)), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			props[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	load := orText(props["LoadState"], "unknown")
	active := orText(props["ActiveState"], "unknown")
	result := orText(props["Result"], "unknown")
	exit := orText(props["ExecMainStatus"], "unknown")
	healthy := load == "loaded" && active != "failed" &&
		(result == "success") && (exit == "0" || exit == "")
	detail := fmt.Sprintf("omaseal-sync.service %s (result=%s, exit=%s)", active, result, exit)
	if load != "loaded" {
		detail = fmt.Sprintf("omaseal-sync.service load state %s (result=%s, exit=%s)", load, result, exit)
	}
	return healthy, detail
}

func toolAvailable(rt *tailscaleRuntime, name string) bool {
	_, err := rt.LookPath(name)
	return err == nil
}

func toolDetail(rt *tailscaleRuntime, name string) string {
	p, err := rt.LookPath(name)
	if err != nil {
		return name + " not found on PATH"
	}
	return p
}

func disableTailscaleSyncFeature(args []string, progress io.Writer) error {
	return disableTailscaleSyncWithRuntime(defaultTailscaleRuntime(), args, progress)
}

func disableTailscaleSyncWithRuntime(rt *tailscaleRuntime, args []string, progress io.Writer) (retErr error) {
	for _, a := range args {
		switch a {
		case "-h", "--help":
			return errors.New("usage: omaseal features disable tailscale-sync")
		case "--yes", "-y":
			// Accepted for scriptability; disable is already explicit.
		default:
			return fmt.Errorf("unknown flag %q", a)
		}
	}
	lock, err := acquireFeatureOperationLock("tailscale-sync")
	if err != nil {
		return err
	}
	defer closeFeatureOperationLock(lock, &retErr)
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	st, err := loadFeatureState("tailscale-sync")
	if err != nil {
		return err
	}
	role := ""
	if cfg.TailscaleSync != nil {
		role = cfg.TailscaleSync.Role
	}
	if role == "" && len(st.Files) == 0 {
		fmt.Fprintln(progress, "  tailscale-sync is not enabled")
		return nil
	}
	paths, err := resolveTailscalePaths(rt)
	if err != nil {
		return err
	}
	var present, absent []string
	for _, u := range []struct{ name, path string }{
		{"omaseal-sync.path", paths.pathUnit},
		{"omaseal-sync.timer", paths.timerUnit},
	} {
		if _, err := os.Lstat(u.path); err == nil {
			present = append(present, u.name)
		} else {
			absent = append(absent, u.name)
		}
	}
	servicePresent := false
	if _, err := os.Lstat(paths.serviceUnit); err == nil {
		servicePresent = true
	}
	// Only units with files go to `disable`: some systemd releases reject a
	// missing unit file.
	if len(present) > 0 && rt.GOOS == "linux" {
		if _, _, err := rt.Run("systemctl", append([]string{"--user", "disable", "--now"}, present...)...); err != nil {
			return fmt.Errorf("stop omaseal-sync units: %w (no files were removed)", err)
		}
		fmt.Fprintf(progress, "  stopped %s\n", strings.Join(present, " and "))
	}
	// systemd keeps a unit loaded and running after its file is deleted, so a
	// missing file does not prove there is nothing to stop.
	if rt.GOOS == "linux" && (role == "primary" || len(st.Files) > 0) {
		for _, unit := range absent {
			running, err := tailscaleUnitRunning(rt, unit)
			if err != nil {
				return fmt.Errorf("check %s: %w (no files were removed)", unit, err)
			}
			if !running {
				continue
			}
			if _, _, err := rt.Run("systemctl", "--user", "stop", unit); err != nil {
				return fmt.Errorf("stop %s: %w (no files were removed)", unit, err)
			}
			fmt.Fprintf(progress, "  stopped %s\n", unit)
		}
		if !servicePresent {
			running, err := tailscaleUnitRunning(rt, "omaseal-sync.service")
			if err != nil {
				return fmt.Errorf("check omaseal-sync.service: %w (no files were removed)", err)
			}
			servicePresent = running
		}
	}
	if servicePresent && rt.GOOS == "linux" {
		if _, _, err := rt.Run("systemctl", "--user", "stop", "omaseal-sync.service"); err != nil {
			return fmt.Errorf("stop omaseal-sync.service: %w (no files were removed)", err)
		}
		fmt.Fprintln(progress, "  stopped omaseal-sync.service")
	}
	managedBefore := len(st.Files)
	left, errs := removeManagedFiles(&st, ownedPaths(st))
	for _, p := range left {
		fmt.Fprintf(progress, "  left %s in place (modified after install)\n", p)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	// Waits for a push that is replacing the store on this machine, and reads
	// the config again so a change made since the start is kept.
	var retained []namedRecipient
	if err := withStoreLock(paths.storeDir, func() error {
		if cfg, err = loadConfig(); err != nil {
			return err
		}
		retained = append(retained, cfg.Recipients...)
		changed := cfg.TailscaleSync != nil
		cfg.TailscaleSync = nil
		if st.ReplicaBefore != nil && cfg.Replica != *st.ReplicaBefore {
			cfg.Replica = *st.ReplicaBefore
			changed = true
		}
		if !changed {
			return nil
		}
		return saveConfig(cfg)
	}); err != nil {
		return err
	}
	if err := removeFeatureState("tailscale-sync"); err != nil {
		return err
	}
	if len(left) == 0 && managedBefore > 0 {
		fmt.Fprintln(progress, "  removed managed sync script and systemd user units")
	} else if managedBefore == 0 {
		fmt.Fprintln(progress, "  no managed sync files needed removal")
	}
	if role == "primary" {
		if len(retained) == 0 {
			fmt.Fprintln(progress, "  no additional recipients retained")
		} else {
			names := make([]string, 0, len(retained))
			for _, r := range retained {
				names = append(names, r.Name)
			}
			fmt.Fprintf(progress, "  retained recipients (not removed): %s\n", strings.Join(names, ", "))
			for _, r := range retained {
				fmt.Fprintf(progress, "  remove with: omaseal recipients rm %s\n", r.Name)
			}
		}
	}
	fmt.Fprintln(progress, "  tailscale-sync disabled; prior replica flag restored")
	if role == "replica" {
		if replicaEnabled(cfg) {
			fmt.Fprintln(progress, "  replica mode is still on here, so the primary can still push to this machine")
		} else {
			fmt.Fprintln(progress, "  this store is writable again; the primary's pushes are now refused and its sync reports an error")
		}
		fmt.Fprintln(progress, "  on the primary: re-run `omaseal features enable tailscale-sync --role primary --hosts <the others>`")
		fmt.Fprintln(progress, "  (or `omaseal features disable tailscale-sync` if there are none), then `omaseal recipients rm <this-host>`")
	}
	return nil
}
