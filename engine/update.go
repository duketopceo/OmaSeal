package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	updateRepo             = "duketopceo/OmaSeal"
	updateSumsAsset        = "sha256sums.txt"
	updateMaxMetadataBytes = 2 << 20
	updateMaxSumsBytes     = 1 << 20
	updateMaxBinaryBytes   = 64 << 20
	updateMaxArchiveBytes  = 256 << 20
	updateMaxArchiveFiles  = 4096
)

var errUnpinnedRelease = errors.New("release has no pinned commit; refusing unverified update")

// updateOptions is the parsed `omaseal update` flag set.
type updateOptions struct {
	expectedHash string
	check        bool
	force        bool
	version      string
	jsonOut      bool
}

// updateResult is both the human summary and the --json contract.
type updateResult struct {
	Current         string `json:"current"`
	Latest          string `json:"latest"`
	Asset           string `json:"asset"`
	SHA256          string `json:"sha256"`
	PairingVerified bool   `json:"pairing_verified"`
	UpdateAvailable bool   `json:"update_available"`
	Updated         bool   `json:"updated"`
	Path            string `json:"path,omitempty"`
	Message         string `json:"message,omitempty"`
}

type githubRelease struct {
	Commit     string        `json:"target_commitish"`
	TagName    string        `json:"tag_name"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	Assets     []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	Digest             string `json:"digest"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// releasePlan is a release whose GitHub asset digest, sha256sums.txt digest,
// and checksum entry for the selected tarball all agree.
type releasePlan struct {
	Tag          string
	AssetName    string
	Asset        githubAsset
	ExpectedHash string
	SumsHash     string
}

// updater holds the injectable pieces so tests never touch GitHub or replace a
// real binary.
type updater struct {
	client        *http.Client
	apiBase       string
	goos          string
	goarch        string
	current       string
	stdout        io.Writer
	stderr        io.Writer
	exePath       func() (string, error)
	versionRunner func(context.Context, string) (string, error)
}

func newUpdater() *updater {
	return &updater{
		client:        &http.Client{Timeout: 90 * time.Second},
		apiBase:       "https://api.github.com",
		goos:          runtime.GOOS,
		goarch:        runtime.GOARCH,
		current:       version,
		stdout:        os.Stdout,
		stderr:        os.Stderr,
		exePath:       os.Executable,
		versionRunner: runBinaryVersion,
	}
}

// handleUpdate is dispatched before selectStore so a broken or locked store
// cannot block updating the binary itself.
func handleUpdate() {
	opts, err := parseUpdateArgs(os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "omaseal update:", err)
		os.Exit(1)
	}
	u := newUpdater()
	if err := u.run(context.Background(), opts); err != nil {
		fmt.Fprintln(os.Stderr, "omaseal update:", err)
		os.Exit(1)
	}
}

func parseUpdateArgs(args []string) (updateOptions, error) {
	var opts updateOptions
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--check" || arg == "-c":
			opts.check = true
		case arg == "--force" || arg == "-f":
			opts.force = true
		case arg == "--json":
			opts.jsonOut = true
		case arg == "--expected-sha256":
			i++
			if i >= len(args) || len(args[i]) != 64 {
				return opts, errors.New("expected a SHA-256 digest")
			}
			if _, e := hex.DecodeString(args[i]); e != nil {
				return opts, errors.New("invalid SHA-256 digest")
			}
			opts.expectedHash = args[i]
		case arg == "--version" || arg == "-V":
			if i+1 >= len(args) {
				return opts, errors.New("--version requires a release tag")
			}
			i++
			opts.version = args[i]
		case strings.HasPrefix(arg, "--version="):
			opts.version = strings.TrimPrefix(arg, "--version=")
		case arg == "-h" || arg == "--help":
			return opts, errors.New("usage: omaseal update [--check] [--version <tag>] [--force] [--json]")
		default:
			return opts, fmt.Errorf("unknown argument %q", arg)
		}
	}
	if opts.version != "" {
		tag, err := normalizeReleaseTag(opts.version)
		if err != nil {
			return opts, err
		}
		opts.version = tag
	}
	return opts, nil
}

func (u *updater) run(ctx context.Context, opts updateOptions) error {
	plan, err := u.prepare(ctx, opts.version)
	if err != nil {
		return err
	}
	if opts.expectedHash != "" && !hashEqual(opts.expectedHash, plan.ExpectedHash) {
		return errors.New("release changed since confirmation; check again")
	}
	res := updateResult{
		Current:         u.current,
		Latest:          plan.Tag,
		Asset:           plan.AssetName,
		SHA256:          plan.ExpectedHash,
		PairingVerified: true,
		UpdateAvailable: u.updateAvailable(plan.Tag),
	}
	install := false
	if !opts.check {
		install, err = u.shouldInstall(plan.Tag, opts)
		if err != nil {
			return err
		}
	}
	if opts.check || !install {
		switch {
		case opts.check && res.UpdateAvailable:
			res.Message = "update available"
		case opts.check:
			res.Message = "up to date"
		case u.sameVersion(u.current, plan.Tag):
			res.Message = "already on this version"
		default:
			res.Message = "current version is newer than the latest release"
		}
		return u.printResult(res, opts.jsonOut)
	}

	exe, err := resolveExecutable(u.exePath)
	if err != nil {
		return err
	}
	if strings.Contains(filepath.ToSlash(exe), ".app/Contents/") {
		return errors.New("update the signed app bundle instead of replacing its embedded CLI")
	}
	lock, err := openGateFile(exe + ".update.lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockFile(lock, lockExclusive|lockNonblock); err != nil {
		return fmt.Errorf("cannot acquire update lock: %w", err)
	}
	defer unlockFile(lock)
	tmp, err := u.downloadAndStage(ctx, plan, filepath.Dir(exe))
	if err != nil {
		return err
	}
	defer os.Remove(tmp)

	gotVersion, err := u.versionRunner(ctx, tmp)
	if err != nil {
		return fmt.Errorf("staged binary failed --version: %w", err)
	}
	if !u.sameVersion(gotVersion, plan.Tag) {
		return fmt.Errorf("staged binary reports %q, expected %s", gotVersion, plan.Tag)
	}
	if err := swapBinary(exe, tmp, func() error {
		got, e := u.versionRunner(ctx, exe)
		if e != nil {
			return e
		}
		if !u.sameVersion(got, plan.Tag) {
			return fmt.Errorf("installed version %q does not match %s", got, plan.Tag)
		}
		return nil
	}); err != nil {
		return err
	}
	res.Updated = true
	res.Path = exe
	res.Message = fmt.Sprintf("updated %s to %s", exe, plan.Tag)
	return u.printResult(res, opts.jsonOut)
}

func (u *updater) printResult(res updateResult, jsonOut bool) error {
	if jsonOut {
		enc := json.NewEncoder(u.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	if res.Updated {
		fmt.Fprintf(u.stdout, "updated %s: %s -> %s\n", res.Path, res.Current, res.Latest)
		fmt.Fprintf(u.stdout, "verified sha256 %s (GitHub asset digest paired with %s)\n", res.SHA256, updateSumsAsset)
		return nil
	}
	fmt.Fprintf(u.stdout, "current: %s\n", res.Current)
	fmt.Fprintf(u.stdout, "latest:  %s\n", res.Latest)
	fmt.Fprintf(u.stdout, "asset:   %s\n", res.Asset)
	fmt.Fprintf(u.stdout, "sha256:  %s (GitHub digest paired with %s)\n", res.SHA256, updateSumsAsset)
	fmt.Fprintln(u.stdout, res.Message)
	return nil
}

func (u *updater) shouldInstall(tag string, opts updateOptions) (bool, error) {
	cur := strings.TrimSpace(u.current)
	if opts.version != "" {
		if u.sameVersion(cur, tag) && !opts.force {
			return false, nil
		}
		return true, nil
	}
	if !isReleaseVersion(cur) {
		if !opts.force {
			return false, fmt.Errorf("current build %q is not a release version; pass --force to replace it", cur)
		}
		return true, nil
	}
	if compareVersions(cur, tag) < 0 || opts.force {
		return true, nil
	}
	return false, nil
}

func (u *updater) updateAvailable(tag string) bool {
	if u.sameVersion(u.current, tag) {
		return false
	}
	if !isReleaseVersion(u.current) {
		return true
	}
	return compareVersions(u.current, tag) < 0
}

// prepare resolves a release and proves the pairing before any binary is
// downloaded: GitHub's API digest for the tarball must equal both the digest
// of sha256sums.txt from the API and the tarball's entry in that file.
func (u *updater) prepare(ctx context.Context, tag string) (releasePlan, error) {
	assetName, err := releaseAssetName(u.goos, u.goarch)
	if err != nil {
		return releasePlan{}, err
	}
	rel, err := u.fetchRelease(ctx, tag)
	if err != nil {
		return releasePlan{}, err
	}
	if rel.Draft || rel.Prerelease {
		return releasePlan{}, fmt.Errorf("release %s is a draft or prerelease", rel.TagName)
	}
	normalized, err := normalizeReleaseTag(rel.TagName)
	if err != nil {
		return releasePlan{}, fmt.Errorf("release has invalid tag %q: %w", rel.TagName, err)
	}
	if rel.TagName != normalized || !tuiStableTag(normalized) {
		return releasePlan{}, errors.New("release tag is not a canonical stable version")
	}
	if tag != "" && normalized != tag {
		return releasePlan{}, fmt.Errorf("release metadata returned tag %s for requested %s", normalized, tag)
	}
	if err := u.verifyReleaseCI(ctx, normalized, rel.Commit); err != nil {
		return releasePlan{}, err
	}
	binAsset, err := findAsset(rel.Assets, assetName)
	if err != nil {
		return releasePlan{}, err
	}
	sumsAsset, err := findAsset(rel.Assets, updateSumsAsset)
	if err != nil {
		return releasePlan{}, err
	}
	binHash, err := digestHex(binAsset.Digest)
	if err != nil {
		return releasePlan{}, fmt.Errorf("GitHub asset %s: %w", binAsset.Name, err)
	}
	sumsHash, err := digestHex(sumsAsset.Digest)
	if err != nil {
		return releasePlan{}, fmt.Errorf("GitHub asset %s: %w", sumsAsset.Name, err)
	}
	body, err := u.fetchBytes(ctx, sumsAsset.BrowserDownloadURL, updateMaxSumsBytes)
	if err != nil {
		return releasePlan{}, fmt.Errorf("download %s: %w", updateSumsAsset, err)
	}
	if got := sha256Hex(body); !hashEqual(got, sumsHash) {
		return releasePlan{}, fmt.Errorf("%s does not match its GitHub digest", updateSumsAsset)
	}
	entry, err := checksumForFile(body, assetName)
	if err != nil {
		return releasePlan{}, fmt.Errorf("%s: %w", updateSumsAsset, err)
	}
	if !hashEqual(entry, binHash) {
		return releasePlan{}, fmt.Errorf("sha256 pairing failed for %s: GitHub API digest %s != %s entry %s",
			assetName, binHash, updateSumsAsset, entry)
	}
	if binAsset.Size < 0 || binAsset.Size > updateMaxArchiveBytes {
		return releasePlan{}, fmt.Errorf("GitHub asset %s has unexpected size %d", assetName, binAsset.Size)
	}
	return releasePlan{
		Tag:          normalized,
		AssetName:    assetName,
		Asset:        binAsset,
		ExpectedHash: binHash,
		SumsHash:     sumsHash,
	}, nil
}

// A passing PR build is not proof that the merged commit passed. Resolve the
// tag independently and check the most recent main push run for that SHA.
func (u *updater) verifyReleaseCI(ctx context.Context, tag, sha string) error {
	if b, e := hex.DecodeString(sha); e != nil || len(b) != 20 {
		return errUnpinnedRelease
	}
	base := strings.TrimRight(u.apiBase, "/") + "/repos/" + updateRepo
	body, err := u.fetchBytes(ctx, base+"/commits/"+url.PathEscape(tag), updateMaxMetadataBytes)
	if err != nil {
		return fmt.Errorf("verify release tag: %w", err)
	}
	var commit struct {
		SHA string `json:"sha"`
	}
	if json.Unmarshal(body, &commit) != nil || commit.SHA != sha {
		return errors.New("release tag and pinned commit disagree")
	}
	body, err = u.fetchBytes(ctx, base+"/actions/workflows/ci.yml/runs?branch=main&event=push&per_page=1&head_sha="+sha, updateMaxMetadataBytes)
	if err != nil {
		return fmt.Errorf("verify release CI: %w", err)
	}
	var result struct {
		Runs []struct {
			SHA                       string `json:"head_sha"`
			Branch                    string `json:"head_branch"`
			Event, Status, Conclusion string
		} `json:"workflow_runs"`
	}
	if json.Unmarshal(body, &result) != nil || len(result.Runs) != 1 {
		return errors.New("no verifiable main CI run for release")
	}
	run := result.Runs[0]
	if run.SHA != sha || run.Branch != "main" || run.Event != "push" || run.Status != "completed" || run.Conclusion != "success" {
		return errors.New("release commit has not passed main CI")
	}
	return nil
}

func (u *updater) fetchRelease(ctx context.Context, tag string) (githubRelease, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", strings.TrimRight(u.apiBase, "/"), updateRepo)
	if tag != "" {
		endpoint = fmt.Sprintf("%s/repos/%s/releases/tags/%s", strings.TrimRight(u.apiBase, "/"), updateRepo, url.PathEscape(tag))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return githubRelease{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "omaseal-updater/"+u.current)
	resp, err := u.client.Do(req)
	if err != nil {
		return githubRelease{}, fmt.Errorf("fetch release metadata: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, updateMaxMetadataBytes+1))
	if err != nil {
		return githubRelease{}, fmt.Errorf("read release metadata: %w", err)
	}
	if len(body) > updateMaxMetadataBytes {
		return githubRelease{}, errors.New("release metadata exceeds size limit")
	}
	if resp.StatusCode != http.StatusOK {
		return githubRelease{}, fmt.Errorf("GitHub API %s: HTTP %d", endpoint, resp.StatusCode)
	}
	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return githubRelease{}, fmt.Errorf("decode release metadata: %w", err)
	}
	if rel.TagName == "" {
		return githubRelease{}, errors.New("release metadata has no tag_name")
	}
	return rel, nil
}

func (u *updater) fetchBytes(ctx context.Context, rawURL string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "omaseal-updater/"+u.current)
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > max {
		return nil, errors.New("response exceeds size limit")
	}
	return body, nil
}

// downloadAndStage downloads the tarball, checks its paired SHA-256, and
// writes only the expected binary into a temp file beside the target.
func (u *updater) downloadAndStage(ctx context.Context, plan releasePlan, targetDir string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, plan.Asset.BrowserDownloadURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "omaseal-updater/"+u.current)
	resp, err := u.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", plan.AssetName, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", plan.AssetName, resp.StatusCode)
	}
	limit := int64(updateMaxArchiveBytes)
	if plan.Asset.Size > 0 {
		limit = plan.Asset.Size
	}
	tarFile, err := os.CreateTemp("", "omaseal-update-*.tar.gz")
	if err != nil {
		return "", err
	}
	tarPath := tarFile.Name()
	defer os.Remove(tarPath)
	h := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tarFile, h), io.LimitReader(resp.Body, limit+1))
	closeErr := tarFile.Close()
	if copyErr != nil {
		return "", fmt.Errorf("download %s: %w", plan.AssetName, copyErr)
	}
	if closeErr != nil {
		return "", closeErr
	}
	if written > limit {
		return "", fmt.Errorf("%s exceeds expected size %d", plan.AssetName, limit)
	}
	if plan.Asset.Size > 0 && written != plan.Asset.Size {
		return "", fmt.Errorf("%s size %d does not match GitHub asset size %d", plan.AssetName, written, plan.Asset.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !hashEqual(got, plan.ExpectedHash) {
		return "", fmt.Errorf("%s SHA-256 mismatch: got %s, expected %s", plan.AssetName, got, plan.ExpectedHash)
	}
	binary, err := extractReleaseBinary(tarPath, plan.Tag, u.goos, u.goarch)
	if err != nil {
		return "", err
	}
	// Stage beside the installed binary so the final rename stays on one
	// filesystem and is atomic.
	tmp, err := os.CreateTemp(targetDir, ".omaseal-update-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(binary); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	cleanup = false
	return tmpPath, nil
}

func (u *updater) sameVersion(a, b string) bool {
	_, _, oka := parseReleaseVersion(a)
	_, _, okb := parseReleaseVersion(b)
	if oka && okb {
		return compareVersions(a, b) == 0
	}
	return strings.TrimPrefix(strings.TrimSpace(a), "v") == strings.TrimPrefix(strings.TrimSpace(b), "v")
}

// releaseAssetName maps the release matrix names to the running platform.
func releaseAssetName(goos, goarch string) (string, error) {
	if goos != "linux" && goos != "darwin" {
		return "", fmt.Errorf("in-place updates are unavailable for %s/%s", goos, goarch)
	}
	switch goarch {
	case "amd64":
		return "omaseal-" + goos + "-x86_64.tar.gz", nil
	case "arm64":
		return "omaseal-" + goos + "-aarch64.tar.gz", nil
	default:
		return "", fmt.Errorf("no release asset for %s/%s", goos, goarch)
	}
}

func normalizeReleaseTag(tag string) (string, error) {
	t := strings.TrimSpace(tag)
	if t == "" {
		return "", errors.New("empty release tag")
	}
	if !strings.HasPrefix(t, "v") {
		t = "v" + t
	}
	if _, _, ok := parseReleaseVersion(t); !ok {
		return "", fmt.Errorf("invalid release tag %q (want vMAJOR.MINOR.PATCH[-prerelease])", tag)
	}
	return t, nil
}

// parseReleaseVersion accepts vMAJOR.MINOR.PATCH with an optional prerelease.
// Build metadata is rejected so tags cannot smuggle path characters.
func parseReleaseVersion(v string) ([3]int, string, bool) {
	var out [3]int
	s := strings.TrimPrefix(strings.TrimSpace(v), "v")
	if s == "" {
		return out, "", false
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		return out, "", false
	}
	core := s
	pre := ""
	if i := strings.IndexByte(s, '-'); i >= 0 {
		core, pre = s[:i], s[i+1:]
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return out, "", false
	}
	for i, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') {
			return out, "", false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, "", false
		}
		out[i] = n
	}
	if pre != "" {
		for _, r := range pre {
			if (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '.' && r != '-' {
				return out, "", false
			}
		}
	}
	return out, pre, true
}

func isReleaseVersion(v string) bool {
	_, _, ok := parseReleaseVersion(v)
	return ok
}

func compareVersions(a, b string) int {
	va, pa, oka := parseReleaseVersion(a)
	vb, pb, okb := parseReleaseVersion(b)
	if !oka || !okb {
		return 0
	}
	for i := range va {
		if va[i] != vb[i] {
			if va[i] < vb[i] {
				return -1
			}
			return 1
		}
	}
	if pa == pb {
		return 0
	}
	if pa == "" {
		return 1 // release is newer than its prerelease
	}
	if pb == "" {
		return -1
	}
	return strings.Compare(pa, pb)
}

func findAsset(assets []githubAsset, name string) (githubAsset, error) {
	var found []githubAsset
	for _, a := range assets {
		if a.Name == name {
			found = append(found, a)
		}
	}
	if len(found) == 0 {
		return githubAsset{}, fmt.Errorf("release has no asset %q", name)
	}
	if len(found) > 1 {
		return githubAsset{}, fmt.Errorf("release has duplicate assets named %q", name)
	}
	a := found[0]
	if a.BrowserDownloadURL == "" {
		return githubAsset{}, fmt.Errorf("asset %s has no download URL", name)
	}
	return a, nil
}

func digestHex(digest string) (string, error) {
	raw := strings.TrimSpace(digest)
	if raw == "" {
		return "", errors.New("GitHub API returned no digest; refusing unpaired update")
	}
	h, ok := strings.CutPrefix(strings.ToLower(raw), "sha256:")
	if !ok {
		return "", fmt.Errorf("unsupported digest %q (want sha256:<hex>)", raw)
	}
	if len(h) != 64 {
		return "", fmt.Errorf("invalid sha256 digest length %d", len(h))
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", fmt.Errorf("invalid sha256 digest: %w", err)
	}
	return h, nil
}

func checksumForFile(sums []byte, filename string) (string, error) {
	var matched string
	for _, line := range strings.Split(string(sums), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return "", fmt.Errorf("malformed checksum line %q", line)
		}
		if len(fields[0]) != 64 {
			return "", fmt.Errorf("invalid sha256 for %s", fields[1])
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			return "", fmt.Errorf("invalid sha256 for %s", fields[1])
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name != filename {
			continue
		}
		hash := strings.ToLower(fields[0])
		if matched != "" && matched != hash {
			return "", fmt.Errorf("conflicting checksum entries for %s", filename)
		}
		matched = hash
	}
	if matched == "" {
		return "", fmt.Errorf("no checksum entry for %s", filename)
	}
	return matched, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hashEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(a)), []byte(strings.ToLower(b))) == 1
}

// extractReleaseBinary reads the gzip/tar archive safely and returns only the
// expected binary. It rejects traversal, links, duplicate binaries, and
// oversized archives instead of trying to repair them.
func extractReleaseBinary(tarPath, tag, goos, goarch string) ([]byte, error) {
	archName := ""
	switch goarch {
	case "amd64":
		archName = "x86_64"
	case "arm64":
		archName = "aarch64"
	default:
		return nil, fmt.Errorf("no release asset for %s/%s", goos, goarch)
	}
	expected := fmt.Sprintf("omaseal-%s-%s/omaseal", goos, archName)
	f, err := os.Open(tarPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("release archive is not valid gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var binary []byte
	var total int64
	files := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read release archive: %w", err)
		}
		files++
		if files > updateMaxArchiveFiles {
			return nil, errors.New("release archive has too many entries")
		}
		if hdr.Size < 0 || hdr.Size > updateMaxArchiveBytes {
			return nil, fmt.Errorf("release archive entry %q has invalid size %d", hdr.Name, hdr.Size)
		}
		total += hdr.Size
		if total > updateMaxArchiveBytes {
			return nil, errors.New("release archive exceeds uncompressed size limit")
		}
		clean := path.Clean(strings.ReplaceAll(hdr.Name, "\\", "/"))
		if clean == "." {
			continue
		}
		if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, fmt.Errorf("release archive entry %q escapes its root", hdr.Name)
		}
		if clean != expected {
			if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
				continue
			}
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return nil, fmt.Errorf("release binary %q is a link, not a regular file", hdr.Name)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("release binary %q is not a regular file", hdr.Name)
		}
		if binary != nil {
			return nil, fmt.Errorf("release archive contains duplicate %q", expected)
		}
		if hdr.Size > updateMaxBinaryBytes {
			return nil, fmt.Errorf("release binary exceeds %d bytes", updateMaxBinaryBytes)
		}
		b, err := io.ReadAll(io.LimitReader(tr, updateMaxBinaryBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read release binary: %w", err)
		}
		if int64(len(b)) != hdr.Size {
			return nil, fmt.Errorf("release binary size mismatch for %s", tag)
		}
		binary = b
	}
	if binary == nil {
		return nil, fmt.Errorf("release archive has no %s", expected)
	}
	return binary, nil
}

func resolveExecutable(exePath func() (string, error)) (string, error) {
	p, err := exePath()
	if err != nil {
		return "", fmt.Errorf("locate running binary: %w", err)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("resolve running binary %s: %w", p, err)
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("running binary %s is not a regular file", real)
	}
	return real, nil
}

func swapBinary(exe, staged string, verify func() error) error {
	dir, err := os.MkdirTemp(filepath.Dir(exe), ".omaseal-rollback-*")
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	backup := filepath.Join(dir, "original")
	if err := os.Link(exe, backup); err != nil {
		if err := copyExecutable(exe, backup); err != nil {
			return fmt.Errorf("back up current binary: %w", err)
		}
	}
	if err := os.Rename(staged, exe); err != nil {
		return errors.Join(fmt.Errorf("replace %s: %w", exe, err), os.Remove(backup))
	}
	// Keep the previous known-good backup intact until the new executable
	// passes in its final location. A failed restore retains the rescue copy.
	if err := verify(); err != nil {
		return restoreUpdate(exe, backup, err)
	}
	if err := os.Rename(backup, exe+".previous"); err != nil {
		return restoreUpdate(exe, backup, err)
	}
	if dir, err := os.Open(filepath.Dir(exe)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func restoreUpdate(exe, backup string, cause error) error {
	if err := os.Rename(backup, exe); err != nil {
		return fmt.Errorf("update failed (%w); recovery copy at %s: %w", cause, backup, err)
	}
	return fmt.Errorf("update rolled back: %w", cause)
}

func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, st.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	return out.Close()
}

// Give the version probe a disposable home. This isolates normal settings
// and logs, not arbitrary code; release checks must precede execution.
func runBinaryVersion(ctx context.Context, binary string) (string, error) {
	home, err := os.MkdirTemp("", "omaseal-probe-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(home)
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, binary, "--version")
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + home,
		"NO_COLOR=1",
		"OMASEAL_GUI_PROMPT=off",
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 0 {
		return "", errors.New("empty --version output")
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 2 || fields[0] != "omaseal" {
		return "", fmt.Errorf("unexpected --version output %q", strings.TrimSpace(string(out)))
	}
	return fields[1], nil
}

// handleDoctorUpdate reports update availability and proves the checksum
// pairing without downloading the tarball.
func handleDoctorUpdate() {
	jsonOut := hasFlag(os.Args, "--json")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	u := newUpdater()
	res := checkUpdateAvailability(ctx, u)
	check := checkResult{
		name:    "update",
		ok:      res.Err == nil,
		message: res.Message,
	}
	if jsonOut {
		emitCheckJSON([]checkResult{check}, "omaseal update")
		if !check.ok {
			os.Exit(1)
		}
		return
	}
	ok := printDoctorResults([]checkResult{check})
	if !ok {
		os.Exit(1)
	}
}

type updateAvailability struct {
	Message string
	Err     error
}

func checkUpdateAvailability(ctx context.Context, u *updater) updateAvailability {
	plan, err := u.prepare(ctx, "")
	if err != nil {
		return updateAvailability{Message: "cannot check for updates: " + err.Error(), Err: err}
	}
	prefix := fmt.Sprintf("current %s, latest %s (%s)", u.current, plan.Tag, plan.AssetName)
	if u.updateAvailable(plan.Tag) {
		return updateAvailability{Message: prefix + " — update available; GitHub SHA-256 pairing verified; run `omaseal update`"}
	}
	return updateAvailability{Message: prefix + " — up to date; GitHub SHA-256 pairing verified"}
}
