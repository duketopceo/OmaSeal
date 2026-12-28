package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRelease struct {
	tag          string
	assetName    string
	tarball      []byte
	sums         []byte
	sumsAssetDig string
	binAssetDig  string
	serveTar     []byte // optional corrupted download bytes
	missingAsset string
}

func makeReleaseTarball(t *testing.T, binary string, extras ...string) []byte {
	t.Helper()
	arch := "x86_64"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, mode int64, data string) {
		t.Helper()
		hdr := &tar.Header{Name: name, Mode: mode, Size: int64(len(data)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.WriteHeader(&tar.Header{Name: "omaseal-linux-" + arch + "/", Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
		t.Fatal(err)
	}
	add("omaseal-linux-"+arch+"/omaseal", 0o755, binary)
	for _, e := range extras {
		add("omaseal-linux-"+arch+"/"+e, 0o644, "extra")
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func fakeBinary(tag string) string {
	return fmt.Sprintf("#!/bin/sh\necho \"omaseal %s (test) linux/amd64\"\n", tag)
}

func newFakeGitHub(t *testing.T, fr *fakeRelease) *httptest.Server {
	t.Helper()
	if fr.assetName == "" {
		fr.assetName = "omaseal-linux-x86_64.tar.gz"
	}
	if fr.sums == nil {
		h := sha256.Sum256(fr.tarball)
		fr.sums = []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(h[:]), fr.assetName))
	}
	binSum := sha256.Sum256(fr.tarball)
	sumsSum := sha256.Sum256(fr.sums)
	binDigest := "sha256:" + hex.EncodeToString(binSum[:])
	sumsDigest := "sha256:" + hex.EncodeToString(sumsSum[:])
	if fr.binAssetDig != "" {
		binDigest = fr.binAssetDig
	}
	if fr.sumsAssetDig != "" {
		sumsDigest = fr.sumsAssetDig
	}
	serveTar := fr.tarball
	if fr.serveTar != nil {
		serveTar = fr.serveTar
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/"+updateRepo+"/releases/latest" || r.URL.Path == "/repos/"+updateRepo+"/releases/tags/"+fr.tag:
			assets := []map[string]any{}
			if fr.missingAsset != fr.assetName {
				assets = append(assets, map[string]any{
					"name":                 fr.assetName,
					"size":                 len(serveTar),
					"digest":               binDigest,
					"browser_download_url": srv.URL + "/download/" + fr.assetName,
				})
			}
			if fr.missingAsset != updateSumsAsset {
				assets = append(assets, map[string]any{
					"name":                 updateSumsAsset,
					"size":                 len(fr.sums),
					"digest":               sumsDigest,
					"browser_download_url": srv.URL + "/download/" + updateSumsAsset,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": fr.tag,
				"draft":    false,
				"assets":   assets,
			})
		case r.URL.Path == "/download/"+updateSumsAsset:
			_, _ = w.Write(fr.sums)
		case r.URL.Path == "/download/"+fr.assetName:
			_, _ = w.Write(serveTar)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestUpdater(srv *httptest.Server, current string) (*updater, *bytes.Buffer) {
	var out bytes.Buffer
	return &updater{
		client:        srv.Client(),
		apiBase:       srv.URL,
		goos:          "linux",
		goarch:        "amd64",
		current:       current,
		stdout:        &out,
		stderr:        &out,
		exePath:       os.Executable,
		versionRunner: runBinaryVersion,
	}, &out
}

func TestChecksumForFile(t *testing.T) {
	h1 := strings.Repeat("a", 64)
	h2 := strings.Repeat("b", 64)
	sums := []byte(fmt.Sprintf("# comment\n%s  one.tar.gz\n%s *two.tar.gz\n", h1, h2))
	got, err := checksumForFile(sums, "two.tar.gz")
	if err != nil || got != h2 {
		t.Fatalf("checksumForFile(two) = %q, %v", got, err)
	}
	if _, err := checksumForFile(sums, "missing.tar.gz"); err == nil {
		t.Fatal("missing file should fail")
	}
	if _, err := checksumForFile([]byte(h1+"  x\n"+h2+"  x\n"), "x"); err == nil {
		t.Fatal("conflicting entries should fail")
	}
	if _, err := checksumForFile([]byte("nothex  x\n"), "x"); err == nil {
		t.Fatal("invalid hash should fail")
	}
}

func TestCompareAndNormalizeVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.7.3", "v0.7.3", 0},
		{"0.7.3", "v0.7.3", 0},
		{"v0.7.2", "v0.7.3", -1},
		{"v0.8.0", "v0.7.9", 1},
		{"v0.7.3-rc.1", "v0.7.3", -1},
		{"v0.7.3", "v0.7.3-rc.1", 1},
	}
	for _, tc := range cases {
		if got := compareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("compareVersions(%q,%q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if got, err := normalizeReleaseTag("0.7.3"); err != nil || got != "v0.7.3" {
		t.Fatalf("normalizeReleaseTag = %q, %v", got, err)
	}
	for _, bad := range []string{"", "../v0.7.3", "v0.7.3+build", "v0.7", "v0.7.3/bad"} {
		if _, err := normalizeReleaseTag(bad); err == nil {
			t.Errorf("normalizeReleaseTag(%q) should fail", bad)
		}
	}
}

func TestReleaseAssetName(t *testing.T) {
	if _, err := releaseAssetName("darwin", "arm64"); err == nil || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("darwin error = %v", err)
	}
	if n, err := releaseAssetName("linux", "amd64"); err != nil || n != "omaseal-linux-x86_64.tar.gz" {
		t.Fatalf("amd64 = %q, %v", n, err)
	}
	if n, err := releaseAssetName("linux", "arm64"); err != nil || n != "omaseal-linux-aarch64.tar.gz" {
		t.Fatalf("arm64 = %q, %v", n, err)
	}
}

func TestPreparePairsGitHubDigestWithChecksums(t *testing.T) {
	tar := makeReleaseTarball(t, fakeBinary("v0.7.3"), "README.md")
	fr := &fakeRelease{tag: "v0.7.3", tarball: tar}
	srv := newFakeGitHub(t, fr)
	u, _ := newTestUpdater(srv, "v0.7.2")
	plan, err := u.prepare(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(tar)
	if plan.ExpectedHash != hex.EncodeToString(want[:]) {
		t.Fatalf("expected hash = %s", plan.ExpectedHash)
	}
	if plan.Tag != "v0.7.3" || plan.AssetName != "omaseal-linux-x86_64.tar.gz" {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestPrepareFailsOnPairingMismatch(t *testing.T) {
	tar := makeReleaseTarball(t, fakeBinary("v0.7.3"))
	wrong := strings.Repeat("1", 64)

	t.Run("checksum entry disagrees with GitHub digest", func(t *testing.T) {
		fr := &fakeRelease{tag: "v0.7.3", tarball: tar, sums: []byte(wrong + "  omaseal-linux-x86_64.tar.gz\n")}
		srv := newFakeGitHub(t, fr)
		u, _ := newTestUpdater(srv, "v0.7.2")
		if _, err := u.prepare(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "pairing failed") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing GitHub digest", func(t *testing.T) {
		fr := &fakeRelease{tag: "v0.7.3", tarball: tar, binAssetDig: "missing"}
		srv := newFakeGitHub(t, fr)
		u, _ := newTestUpdater(srv, "v0.7.2")
		if _, err := u.prepare(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "sha256") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("checksum file disagrees with GitHub digest", func(t *testing.T) {
		fr := &fakeRelease{tag: "v0.7.3", tarball: tar, sumsAssetDig: "sha256:" + wrong}
		srv := newFakeGitHub(t, fr)
		u, _ := newTestUpdater(srv, "v0.7.2")
		if _, err := u.prepare(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "does not match its GitHub digest") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing checksum asset", func(t *testing.T) {
		fr := &fakeRelease{tag: "v0.7.3", tarball: tar, missingAsset: updateSumsAsset}
		srv := newFakeGitHub(t, fr)
		u, _ := newTestUpdater(srv, "v0.7.2")
		if _, err := u.prepare(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "no asset") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestUpdateCheckReportsAvailability(t *testing.T) {
	tar := makeReleaseTarball(t, fakeBinary("v0.7.3"))
	srv := newFakeGitHub(t, &fakeRelease{tag: "v0.7.3", tarball: tar})
	u, out := newTestUpdater(srv, "v0.7.2")
	if err := u.run(context.Background(), updateOptions{check: true, jsonOut: true}); err != nil {
		t.Fatal(err)
	}
	var res updateResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("json: %v (%q)", err, out.String())
	}
	if !res.UpdateAvailable || !res.PairingVerified || res.Updated {
		t.Fatalf("result = %+v", res)
	}
}

func TestUpdateCheckWorksForDevBuilds(t *testing.T) {
	tar := makeReleaseTarball(t, fakeBinary("v0.7.3"))
	srv := newFakeGitHub(t, &fakeRelease{tag: "v0.7.3", tarball: tar})
	u, out := newTestUpdater(srv, "dev")
	if err := u.run(context.Background(), updateOptions{check: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "update available") {
		t.Fatalf("output = %q", out.String())
	}
}

func TestUpdateInstallsVerifiedBinaryAtomically(t *testing.T) {
	oldBinary := "#!/bin/sh\necho old\n"
	tar := makeReleaseTarball(t, fakeBinary("v0.7.3"), "README.md")
	srv := newFakeGitHub(t, &fakeRelease{tag: "v0.7.3", tarball: tar})
	u, out := newTestUpdater(srv, "v0.7.2")
	dir := t.TempDir()
	target := filepath.Join(dir, "omaseal")
	if err := os.WriteFile(target, []byte(oldBinary), 0o755); err != nil {
		t.Fatal(err)
	}
	u.exePath = func() (string, error) { return target, nil }
	if err := u.run(context.Background(), updateOptions{}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != fakeBinary("v0.7.3") {
		t.Fatalf("installed binary = %q", got)
	}
	st, err := os.Stat(target)
	if err != nil || st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("installed mode = %v, %v", st.Mode(), err)
	}
	backup, err := os.ReadFile(target + ".previous")
	if err != nil || string(backup) != oldBinary {
		t.Fatalf("backup = %q, %v", backup, err)
	}
	if !strings.Contains(out.String(), "updated") || !strings.Contains(out.String(), target) {
		t.Fatalf("output = %q", out.String())
	}
}

func TestUpdateFailureLeavesBinaryUntouched(t *testing.T) {
	tar := makeReleaseTarball(t, fakeBinary("v0.7.3"))
	corrupt := bytes.Clone(tar)
	corrupt[len(corrupt)-1] ^= 0xff
	srv := newFakeGitHub(t, &fakeRelease{tag: "v0.7.3", tarball: tar, serveTar: corrupt})
	u, _ := newTestUpdater(srv, "v0.7.2")
	dir := t.TempDir()
	target := filepath.Join(dir, "omaseal")
	old := "old bytes"
	if err := os.WriteFile(target, []byte(old), 0o755); err != nil {
		t.Fatal(err)
	}
	u.exePath = func() (string, error) { return target, nil }
	if err := u.run(context.Background(), updateOptions{}); err == nil {
		t.Fatal("corrupted tarball should fail")
	}
	got, _ := os.ReadFile(target)
	if string(got) != old {
		t.Fatalf("target changed: %q", got)
	}
	if _, err := os.Stat(target + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("backup should not exist after pre-swap failure: %v", err)
	}
}

func TestUpdateRefusesVersionMismatch(t *testing.T) {
	tar := makeReleaseTarball(t, fakeBinary("v0.7.3"))
	srv := newFakeGitHub(t, &fakeRelease{tag: "v0.7.3", tarball: tar})
	u, _ := newTestUpdater(srv, "v0.7.2")
	u.versionRunner = func(context.Context, string) (string, error) { return "v0.0.0", nil }
	dir := t.TempDir()
	target := filepath.Join(dir, "omaseal")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	u.exePath = func() (string, error) { return target, nil }
	if err := u.run(context.Background(), updateOptions{}); err == nil || !strings.Contains(err.Error(), "expected v0.7.3") {
		t.Fatalf("err = %v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old" {
		t.Fatalf("target changed: %q", got)
	}
}

func TestUpdateDevBuildRequiresForce(t *testing.T) {
	tar := makeReleaseTarball(t, fakeBinary("v0.7.3"))
	srv := newFakeGitHub(t, &fakeRelease{tag: "v0.7.3", tarball: tar})
	u, _ := newTestUpdater(srv, "dev")
	if err := u.run(context.Background(), updateOptions{}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("err = %v", err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "omaseal")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	u.exePath = func() (string, error) { return target, nil }
	if err := u.run(context.Background(), updateOptions{force: true}); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateExplicitVersionTag(t *testing.T) {
	tar := makeReleaseTarball(t, fakeBinary("v0.7.2"))
	srv := newFakeGitHub(t, &fakeRelease{tag: "v0.7.2", tarball: tar})
	u, _ := newTestUpdater(srv, "v0.7.3")
	dir := t.TempDir()
	target := filepath.Join(dir, "omaseal")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	u.exePath = func() (string, error) { return target, nil }
	if err := u.run(context.Background(), updateOptions{version: "v0.7.2"}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(target)
	if !strings.Contains(string(got), "v0.7.2") {
		t.Fatalf("target = %q", got)
	}
}

func TestExtractReleaseBinaryRejectsUnsafeArchives(t *testing.T) {
	makeTar := func(fn func(*tar.Writer)) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		fn(tw)
		_ = tw.Close()
		_ = gz.Close()
		return buf.Bytes()
	}
	writeFile := func(tw *tar.Writer, hdr *tar.Header, data string) {
		hdr.Size = int64(len(data))
		_ = tw.WriteHeader(hdr)
		_, _ = tw.Write([]byte(data))
	}
	cases := map[string]func(*tar.Writer){
		"traversal": func(tw *tar.Writer) {
			writeFile(tw, &tar.Header{Name: "../escape", Mode: 0o644, Typeflag: tar.TypeReg}, "x")
			writeFile(tw, &tar.Header{Name: "omaseal-linux-x86_64/omaseal", Mode: 0o755, Typeflag: tar.TypeReg}, "bin")
		},
		"symlink binary": func(tw *tar.Writer) {
			writeFile(tw, &tar.Header{Name: "omaseal-linux-x86_64/omaseal", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "/bin/sh"}, "")
		},
		"duplicate binary": func(tw *tar.Writer) {
			writeFile(tw, &tar.Header{Name: "omaseal-linux-x86_64/omaseal", Mode: 0o755, Typeflag: tar.TypeReg}, "one")
			writeFile(tw, &tar.Header{Name: "omaseal-linux-x86_64/omaseal", Mode: 0o755, Typeflag: tar.TypeReg}, "two")
		},
		"missing binary": func(tw *tar.Writer) {
			writeFile(tw, &tar.Header{Name: "omaseal-linux-x86_64/README.md", Mode: 0o644, Typeflag: tar.TypeReg}, "readme")
		},
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "a.tar.gz")
			if err := os.WriteFile(p, makeTar(fn), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := extractReleaseBinary(p, "v0.7.3", "linux", "amd64"); err == nil {
				t.Fatal("unsafe archive should fail")
			}
		})
	}
}

func TestParseUpdateArgs(t *testing.T) {
	opts, err := parseUpdateArgs([]string{"--check", "--version", "0.7.3", "--json"})
	if err != nil {
		t.Fatal(err)
	}
	if !opts.check || !opts.jsonOut || opts.version != "v0.7.3" {
		t.Fatalf("opts = %+v", opts)
	}
	if _, err := parseUpdateArgs([]string{"--bogus"}); err == nil {
		t.Fatal("unknown arg should fail")
	}
}

func TestCheckUpdateAvailability(t *testing.T) {
	tar := makeReleaseTarball(t, fakeBinary("v0.7.3"))
	srv := newFakeGitHub(t, &fakeRelease{tag: "v0.7.3", tarball: tar})
	u, _ := newTestUpdater(srv, "v0.7.2")
	got := checkUpdateAvailability(context.Background(), u)
	if got.Err != nil || !strings.Contains(got.Message, "update available") || !strings.Contains(got.Message, "pairing verified") {
		t.Fatalf("availability = %+v", got)
	}
	u.current = "v0.7.3"
	got = checkUpdateAvailability(context.Background(), u)
	if got.Err != nil || !strings.Contains(got.Message, "up to date") {
		t.Fatalf("availability = %+v", got)
	}
}
