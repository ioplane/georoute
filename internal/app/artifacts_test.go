package app

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/manifest"
)

func captureStdout(t *testing.T) *os.File {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = out
	t.Cleanup(func() {
		os.Stdout = original
		if closeErr := out.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})

	return out
}

func TestSignedOutputRejectsStdout(t *testing.T) {
	dir := t.TempDir()
	out := captureStdout(t)
	f := testFeedFlags(t)
	f.ApplyDefaults()
	f.ManifestOut = filepath.Join(dir, "manifest")
	args := []string{"--target=gobgp-feed", "--mode=render", "--country=UZ", "--manifest-out=" + f.ManifestOut}
	for _, output := range []string{"", TargetOutputStdout} {
		f.TargetOutput = output
		if validationErr := ValidateStartup(f); !errors.Is(validationErr, ErrInvalidStartup) {
			t.Fatalf("output %q: %v", output, validationErr)
		}
		if writeErr := f.WriteSignedOutput(t.Context(), "{}"); !errors.Is(writeErr, ErrInvalidStartup) {
			t.Fatalf("direct write to %q: %v", output, writeErr)
		}
		if output != "" {
			args = append(args, "--target-output="+output)
		}
		assertConfigRejected(t, args...)
	}
	assertConfigRejected(t, append(args, "--version")...)
	if files, readErr := os.ReadDir(dir); readErr != nil || len(files) != 0 {
		t.Fatalf("unexpected output: %v, err=%v", files, readErr)
	}
	if info, statErr := out.Stat(); statErr != nil || info.Size() != 0 {
		t.Fatalf("unexpected stdout: %v, err=%v", info, statErr)
	}
}

func TestVersionIgnoresInvalidEnvironment(t *testing.T) {
	t.Setenv("GEOROUTE_HTTP_TIMEOUT", "invalid")
	if code := RunCLI(t.Context(), []string{"--version"}, "test"); code != 0 {
		t.Fatalf("version exit code = %d", code)
	}
	assertConfigRejected(t, "--version", "--manifest-out=manifest", "--target-output=-")
	assertConfigRejected(t, "--target=gobgp-feed", "--mode=render", "--country=UZ")
}

func TestDiffCLI(t *testing.T) {
	dir := t.TempDir()
	prev, next := filepath.Join(dir, "prev"), filepath.Join(dir, "next")
	for path, s := range map[string]string{prev: "192.0.2.0/31", next: "192.0.2.1/32"} {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for limit, want := range map[string]int{
		"1/2":                                0,
		"1/3":                                1,
		"9007199254740991/18014398509481984": 1,
		"1/0":                                1,
		"0.5":                                1,
		"":                                   1,
	} {
		var f Flags
		fs := flag.NewFlagSet("diff", flag.ContinueOnError)
		RegisterFeedFlags(fs, &f)
		if err := fs.Parse([]string{"--diff-prev", prev, "--diff-next", next, "--max-drop-ratio", limit}); err != nil {
			t.Fatal(err)
		}
		if handled, code := f.HandleArtifacts(t.Context(), fs); !handled || code != want {
			t.Errorf("limit %q: handled=%t code=%d, want %d", limit, handled, code, want)
		}
	}

	var f Flags
	fs := flag.NewFlagSet("diff-positional", flag.ContinueOnError)
	RegisterFeedFlags(fs, &f)
	if err := fs.Parse([]string{"--diff-prev", prev, "--diff-next", next, "unexpected", "--max-drop-ratio", "0/1"}); err != nil {
		t.Fatal(err)
	}
	if handled, code := f.HandleArtifacts(t.Context(), fs); !handled || code != 1 {
		t.Errorf("unexpected positional args: handled=%v code=%d, want true/1", handled, code)
	}
}

func TestCanceledDiffCLI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prefixes")
	if err := os.WriteFile(path, []byte(testPrefix1+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if code := RunCLI(ctx, []string{"--diff-prev=" + path, "--diff-next=" + path}, "test"); code != 1 {
		t.Fatalf("canceled diff: exit %d, want 1", code)
	}
	if info, err := out.Stat(); err != nil || info.Size() != 0 {
		t.Fatalf("unexpected stdout: %v, err=%v", info, err)
	}
}

func TestCancelAfterSigningPreservesOutputs(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	wantFeed := pairBytes(t, f.TargetOutput)
	wantManifest := pairBytes(t, f.ManifestOut)
	before, err := f.artifactPaths(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := f.LoadKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ops := pairOps{syncFile: func(*os.File) error {
		t.Error("staged a file after cancellation")

		return os.ErrInvalid
	}}
	err = ops.signAndPublish(ctx, f, before, manifest.DomainGoBGPV1, secondFeed, func(feed []byte) ([]byte, error) {
		raw, signErr := key.Sign(feed)
		if signErr != nil {
			t.Fatal(signErr)
		}
		cancel()

		return raw, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel after signing: %v", err)
	}
	if !bytes.Equal(wantFeed, pairBytes(t, f.TargetOutput)) {
		t.Error("feed changed after cancellation")
	}
	if !bytes.Equal(wantManifest, pairBytes(t, f.ManifestOut)) {
		t.Error("manifest changed after cancellation")
	}
}

func TestSignedFeed(t *testing.T) {
	f := testFeedFlags(t)
	f.ManifestOut = f.TargetOutput + ".manifest"
	f.KeyFile = f.TargetOutput + ".key"
	key := strings.Repeat("12", 32)
	for path, data := range map[string]string{f.KeyFile: key + "\n", f.GoBGPExcludeFile: "192.0.2.0/24"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{f.KeyFile, f.TargetOutput} {
		conflict := f
		conflict.ManifestOut = path
		if conflict.CheckArtifactPaths() == nil {
			t.Fatal("accepted conflicting paths")
		}
	}
	covers := targetCovers{v6: feedPrefixes(t, "2001:db8::1/128")}
	if err := runTarget(t.Context(), f, discardLogger(), nil, covers); err != nil {
		t.Fatal(err)
	}
	f.VerifyManifest, f.VerifyFeed, f.ManifestOut = f.ManifestOut, f.TargetOutput, ""
	handled, err := f.ProcessArtifacts(t.Context())
	if !handled || err != nil {
		t.Fatalf("ProcessArtifacts verify: handled=%t err=%v", handled, err)
	}
	if err := os.Chmod(f.KeyFile, 0o400); err != nil {
		t.Fatal(err)
	}
	if f.VerifySignedFeed() == nil {
		t.Fatal("accepted non-0600 key mode")
	}
	f.KeyFile = ""
	t.Setenv("GEOROUTE_MANIFEST_KEY_HEX", key)
	if err := f.VerifySignedFeed(); err != nil {
		t.Fatal(err)
	}
}

const (
	firstFeed  = `{"prefix":"192.0.2.0/24"}`
	secondFeed = `{"prefix":"198.51.100.0/24"}`
)

func signedPairFlags(t *testing.T) *Flags {
	t.Helper()
	f := &Flags{Target: TargetGoBGPFeed, TargetOutput: filepath.Join(t.TempDir(), "feed")}
	f.ManifestOut = filepath.Join(t.TempDir(), "manifest")
	f.KeyFile = filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(f.KeyFile, []byte(strings.Repeat("12", 32)), fsio.SecretFileMode); err != nil {
		t.Fatal(err)
	}
	f.VerifyFeed, f.VerifyManifest = f.TargetOutput, f.ManifestOut

	return f
}

func pairBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func verifyPairCLI(t *testing.T, f *Flags, want int, opts ...string) {
	t.Helper()
	args := make([]string, 0, 3+len(opts))
	args = append(args,
		"--verify-feed="+f.TargetOutput,
		"--verify-manifest="+f.ManifestOut,
		"--manifest-key-file="+f.KeyFile,
	)
	if code := RunCLI(t.Context(), append(args, opts...), "test"); code != want {
		t.Fatalf("verify %v exit code = %d, want %d", opts, code, want)
	}
}

func TestSignedPairRequiresSeparateFiles(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	for _, path := range []string{"", TargetOutputStdout, f.TargetOutput, f.KeyFile} {
		f.ManifestOut = path
		if err := f.WriteSignedOutput(t.Context(), firstFeed); !errors.Is(err, ErrInvalidStartup) {
			t.Fatalf("manifest at %q: %v", path, err)
		}
		assertMissing(t, f.TargetOutput)
	}
}

func TestArtifactPathsRejectMissingAliases(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	f := Flags{Country: "UZ", TargetOutput: filepath.Join(dir, "feed")}
	f.ApplyDefaults()
	for _, name := range []string{"feed", "FEED"} {
		f.LastSuccessFile = filepath.Join(link, name)
		assertPathConflict(t, f, "--last-success-file", "--target-output")
	}
	f.LastSuccessFile = filepath.Join(dir, "stamp")
	f.ManifestOut = filepath.Join(dir, "FEED")
	assertPathConflict(t, f, "--target-output", "--manifest-out")
	f.ManifestOut = filepath.Join(dir, "manifest")
	f.BGPToolsOutput = filepath.Join(link, "KEY")
	f.KeyFile = filepath.Join(dir, "key")
	assertPathConflict(t, f, "--bgptools-output", "--manifest-key-file")
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected output: %v, err=%v", entries, err)
	}
}

func TestSignedPairRejectsAliasedParents(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	dir := filepath.Dir(f.TargetOutput)
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	// Exercise the pinned-directory check independently of startup.
	ops := pairOps{rename: (*os.Root).Rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
	for _, name := range []string{"feed", "FEED"} {
		f.ManifestOut = filepath.Join(link, name)
		err := ops.publishPair(t.Context(), f, nil, []byte(firstFeed), []byte("manifest"))
		if !errors.Is(err, ErrInvalidStartup) {
			t.Fatalf("accepted aliased targets: %v", err)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected output: %v, err=%v", entries, err)
	}
}

func TestSignedPairRejectsRedirectedParent(t *testing.T) {
	t.Parallel()
	for _, artifact := range []string{"manifest-key-file", "last-success-file", "bgptools-output"} {
		t.Run(artifact, func(t *testing.T) {
			t.Parallel()
			f := signedPairFlags(t)
			key := pairBytes(t, f.KeyFile)
			protected := filepath.Dir(f.KeyFile)
			f.LastSuccessFile = filepath.Join(protected, "stamp")
			f.BGPToolsOutput = filepath.Join(protected, "extras")
			link := filepath.Join(t.TempDir(), "current")
			if err := os.Symlink(t.TempDir(), link); err != nil {
				t.Fatal(err)
			}
			switch artifact {
			case "manifest-key-file":
				f.TargetOutput = filepath.Join(link, "key")
			case "last-success-file":
				f.ManifestOut = filepath.Join(link, "stamp")
			case "bgptools-output":
				f.TargetOutput = filepath.Join(link, "extras")
			}
			if err := f.CheckArtifactPaths(); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(protected, link); err != nil {
				t.Fatal(err)
			}
			// Enter publication directly to simulate a switch after signing.
			ops := pairOps{syncFile: func(*os.File) error {
				t.Error("staged a file after the parent switch")

				return os.ErrInvalid
			}}
			err := ops.publishPair(t.Context(), f, nil, []byte(firstFeed), []byte("manifest"))
			if !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), "--"+artifact) {
				t.Fatalf("pinned directory conflict: %v", err)
			}
			if writeErr := f.WriteSignedOutput(t.Context(), firstFeed); !errors.Is(writeErr, ErrInvalidStartup) {
				t.Fatalf("redirected output: %v", writeErr)
			}
			if !bytes.Equal(key, pairBytes(t, f.KeyFile)) {
				t.Fatal("signing key changed")
			}
			assertMissing(t, f.LastSuccessFile)
			assertMissing(t, f.BGPToolsOutput)
			assertMissing(t, f.VerifyFeed)
			assertMissing(t, f.VerifyManifest)
		})
	}
}

func TestSignedPairRejectsSwitchDuringSigning(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	link := filepath.Join(t.TempDir(), "current")
	if err := os.Symlink(filepath.Dir(f.TargetOutput), link); err != nil {
		t.Fatal(err)
	}
	f.TargetOutput = filepath.Join(link, "feed")
	before, err := f.artifactPaths(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	ops := pairOps{rename: (*os.Root).Rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
	err = ops.publishPair(t.Context(), f, before, []byte(firstFeed), []byte("manifest"))
	if !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), "changed during signing") {
		t.Fatalf("accepted redirected directory: %v", err)
	}
	assertMissing(t, f.TargetOutput)
	assertMissing(t, f.VerifyFeed)
	assertMissing(t, f.ManifestOut)
}

func TestSignedPairRejectsHardLinkedKey(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	if err := os.Link(f.KeyFile, f.ManifestOut); err != nil {
		t.Fatal(err)
	}
	ops := pairOps{rename: (*os.Root).Rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
	err := ops.publishPair(t.Context(), f, nil, []byte(firstFeed), []byte("manifest"))
	if !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("hard-linked key: %v", err)
	}
	assertMissing(t, f.TargetOutput)
}

func TestProviderCacheRejectedBeforeLoad(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cache := filepath.Join(dir, "data")
	output := filepath.Join(cache, "geofeed-0.csv")
	args := []string{
		"--sources=geofeed", "--geofeed-sources=" + filepath.Join(dir, "missing.csv"),
		"--sources-cache-dir=" + cache, "--target-output=" + output, "--target=file", "--mode=render",
	}
	var f Flags
	fs := flag.NewFlagSet("cache", flag.ContinueOnError)
	RegisterMainFlags(fs, &f, new(bool))
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	f.ApplyDefaults()
	assertPathConflict(t, f, "--sources-cache-dir", "--target-output")
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("expected rejection before source load: %v", err)
	}
	assertConfigRejected(t, args...)
	assertMissing(t, cache)
}

func TestCacheDirectoriesExcludeArtifacts(t *testing.T) {
	t.Parallel()
	cache := t.TempDir()
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(cache, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"target-output", "manifest-out", "last-success-file", "bgptools-output", "manifest-key-file",
	} {
		var f Flags
		fs := flag.NewFlagSet("paths", flag.ContinueOnError)
		RegisterMainFlags(fs, &f, new(bool))
		args := []string{
			"--target-output=" + filepath.Join(t.TempDir(), "feed"),
			"--bgptools-cache-dir=" + cache,
			"--" + name + "=" + filepath.Join(link, "nested", "out"),
		}
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		err := f.CheckArtifactPaths()
		if !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), "--"+name) ||
			!strings.Contains(err.Error(), "--bgptools-cache-dir") {
			t.Fatalf("cache conflict for %s: %v", name, err)
		}
	}
	assertMissing(t, filepath.Join(cache, "nested"))
}

func TestProviderCacheChecksDownloadPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	child := filepath.Join(t.TempDir(), "child")
	if err := os.Mkdir(child, fsio.DefaultDirMode); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	f := Flags{TargetOutput: filepath.Join(dir, "data", "geofeed-0.csv")}
	f.Multi.SourcesCacheDir = link + "/../data"
	err := f.CheckArtifactPaths()
	if !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), "--sources-cache-dir") {
		t.Fatalf("accepted output inside provider download directory: %v", err)
	}
	assertMissing(t, filepath.Join(dir, "data"))
}

func TestArtifactPathsAllowSeparateDirectories(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	dir := t.TempDir()
	f.Multi.SourcesCacheDir = filepath.Join(dir, "data")
	outputs := filepath.Join(dir, "data-out")
	if err := os.Mkdir(outputs, fsio.DefaultDirMode); err != nil {
		t.Fatal(err)
	}
	f.TargetOutput = filepath.Join(outputs, "caf\u00e9")
	f.ManifestOut = filepath.Join(t.TempDir(), "cafe\u0301")
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	verifyPairCLI(t, f, 0)
}

func TestSignedPairRejectsUnicodeInSharedDirectory(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	dir := t.TempDir()
	f.TargetOutput = filepath.Join(dir, "caf\u00e9")
	ops := pairOps{rename: (*os.Root).Rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
	for _, name := range []string{"cafe\u0301", "manifest"} {
		f.ManifestOut = filepath.Join(dir, name)
		if err := f.CheckArtifactPaths(); !errors.Is(err, ErrInvalidStartup) {
			t.Fatalf("accepted ambiguous names: %v", err)
		}
		if err := f.WriteSignedOutput(t.Context(), firstFeed); !errors.Is(err, ErrInvalidStartup) {
			t.Fatalf("accepted Unicode output: %v", err)
		}
		err := ops.publishPair(t.Context(), f, nil, []byte(firstFeed), []byte("manifest"))
		if !errors.Is(err, ErrInvalidStartup) {
			t.Fatalf("accepted Unicode output in pinned directory: %v", err)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected output: %v, err=%v", entries, err)
	}
}

func TestSignedPairRollsBackPublishedAlias(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	root, base, err := fsio.OpenParent(f.TargetOutput)
	if err != nil {
		t.Fatal(err)
	}
	defer fsio.CloseQuietly(root)
	// Simulate a filesystem that resolves both names to one entry only after the feed rename.
	feed := pairFile{dir: root, base: base}
	signed := pairFile{dir: root, base: base}
	ops := pairOps{rename: (*os.Root).Rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
	if err = ops.stagePair(&feed, &signed, []byte(secondFeed), []byte("manifest")); err != nil {
		t.Fatal(err)
	}
	err = ops.commitPair(t.Context(), &feed, &signed, "previous")
	if !errors.Is(err, ErrInvalidStartup) || errors.Is(err, errFeedRollback) {
		t.Fatalf("expected collision and successful rollback: %v", err)
	}
	if signed.staged == "" || string(pairBytes(t, f.TargetOutput)) != firstFeed+"\n" {
		t.Fatal("manifest published or previous feed lost")
	}
	assertMissing(t, filepath.Join(root.Name(), "previous"))
	verifyPairCLI(t, f, 0)
}

func TestSignedPairPreservesDotDotAfterSymlink(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	a, b := t.TempDir(), t.TempDir()
	child := filepath.Join(b, "child")
	if err := os.Mkdir(child, fsio.DefaultDirMode); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(a, "link")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	f.TargetOutput = link + "/../feed"
	f.ManifestOut = filepath.Join(a, "manifest")
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	assertMissing(t, filepath.Join(a, "feed"))
	assertMissing(t, filepath.Join(b, "manifest"))
	f.TargetOutput = filepath.Join(b, "feed")
	verifyPairCLI(t, f, 0)
}

func TestSignedPairSharesRootForLongNames(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	dir := t.TempDir()
	f.TargetOutput = filepath.Join(dir, strings.Repeat("a", 255))
	f.ManifestOut = filepath.Join(dir, strings.Repeat("b", 255))
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	var roots []*os.Root
	rename := func(root *os.Root, src, dst string) error {
		roots = append(roots, root)

		return root.Rename(src, dst)
	}
	ops := pairOps{rename: rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
	if err := f.writeSignedOutput(t.Context(), secondFeed, ops); err != nil {
		t.Fatal(err)
	}
	if len(roots) != 2 || roots[0] != roots[1] {
		t.Fatalf("expected two renames in one root, got %v", roots)
	}
	verifyPairCLI(t, f, 0)
}

func TestSignedPairRejectsParentSwitchBeforeStaging(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "current")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	f := Flags{
		ManifestOut:  filepath.Join(dir, "manifest"),
		TargetOutput: filepath.Join(link, "feed"),
	}
	root, _, err := fsio.OpenParent(f.TargetOutput)
	if err != nil {
		t.Fatal(err)
	}
	defer fsio.CloseQuietly(root)
	if err = os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	other, _, err := fsio.OpenParent(f.ManifestOut)
	if err != nil {
		t.Fatal(err)
	}
	defer fsio.CloseQuietly(other)
	err = f.checkPinnedPaths(root, other, nil)
	if !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("switched feed parent: %v", err)
	}
	if entries, readErr := os.ReadDir(dir); readErr != nil || len(entries) != 0 {
		t.Fatalf("unexpected staging files: %v, err=%v", entries, readErr)
	}
}

func TestSignedPairPinsParentsDuringRollback(t *testing.T) {
	t.Parallel()
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing=%t", existing), func(t *testing.T) {
			t.Parallel()
			f := signedPairFlags(t)
			a, b := filepath.Dir(f.TargetOutput), t.TempDir()
			link := filepath.Join(t.TempDir(), "current")
			if err := os.Symlink(a, link); err != nil {
				t.Fatal(err)
			}
			f.TargetOutput = filepath.Join(link, "feed")
			f.ManifestOut = filepath.Join(link, "manifest")
			f.VerifyManifest = filepath.Join(a, "manifest")
			other := filepath.Join(b, "feed")
			if err := os.WriteFile(other, []byte("untouched"), fsio.SecretFileMode); err != nil {
				t.Fatal(err)
			}
			wantEntries := 0
			if existing {
				if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
					t.Fatal(err)
				}
				wantEntries = 2
			}
			rename := func(dir *os.Root, src, dst string) error {
				if dst != "manifest" {
					return dir.Rename(src, dst)
				}
				if string(pairBytes(t, f.VerifyFeed)) != secondFeed+"\n" {
					t.Fatal("feed not published in original directory")
				}
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(b, link); err != nil {
					t.Fatal(err)
				}

				return os.ErrPermission
			}
			ops := pairOps{rename: rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
			err := f.writeSignedOutput(t.Context(), secondFeed, ops)
			if !errors.Is(err, os.ErrPermission) || errors.Is(err, errFeedRollback) {
				t.Fatalf("rollback: %v", err)
			}
			if string(pairBytes(t, other)) != "untouched" {
				t.Fatal("rollback changed the other directory")
			}
			if entries, readErr := os.ReadDir(a); readErr != nil || len(entries) != wantEntries {
				t.Fatalf("unexpected files after rollback: %v, err=%v", entries, readErr)
			}
			if existing {
				if verifyErr := f.VerifySignedFeed(); verifyErr != nil || string(pairBytes(t, f.VerifyFeed)) != firstFeed+"\n" {
					t.Fatalf("previous generation not restored: %v", verifyErr)
				}
			}
		})
	}
}

func TestSignedPairRollsBackReplacedPublication(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ target, stage, change string }{
		{"feed", "feed", "swap"},
		{"manifest", "manifest", "swap"},
		{"feed", "manifest", "swap"},
		{"feed", "manifest", "overwrite"},
		{"feed", "sync", "truncate"},
		{"feed", "sync", "overwrite"},
		{"manifest", "sync", "truncate"},
		{"manifest", "sync", "overwrite"},
	} {
		t.Run(tc.target+"/"+tc.stage+"/"+tc.change, func(t *testing.T) {
			t.Parallel()
			f := signedPairFlags(t)
			if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
				t.Fatal(err)
			}
			before := map[string][]byte{
				f.TargetOutput: pairBytes(t, f.TargetOutput),
				f.ManifestOut:  pairBytes(t, f.ManifestOut),
			}
			target := f.TargetOutput
			if tc.target == "manifest" {
				target = f.ManifestOut
			}
			changed := false
			ops := defaultPairOps()
			ops.rename = func(dir *os.Root, src, dst string) error {
				if err := dir.Rename(src, dst); err != nil {
					return err
				}
				if !strings.HasPrefix(src, ".georoute-tmp-") {
					return nil
				}
				if tc.stage == "feed" && dst == "manifest" {
					t.Fatal("manifest published after feed replacement")
				}
				if dst != tc.stage {
					return nil
				}
				changed = true

				return changePublishedFile(t, target, tc.change)
			}
			ops.syncDir = func(dir *os.Root) error {
				if err := fsio.SyncParent(dir); err != nil {
					return err
				}
				if tc.stage == "sync" && !changed && filepath.Clean(dir.Name()) == filepath.Dir(f.ManifestOut) {
					changed = true

					return changePublishedFile(t, target, tc.change)
				}

				return nil
			}
			err := f.writeSignedOutput(t.Context(), secondFeed, ops)
			if !changed || !errors.Is(err, fsio.ErrArtifact) || errors.Is(err, errFeedRollback) {
				t.Fatalf("expected publication failure and successful rollback: %v", err)
			}
			assertStagingUnchanged(t, before)
			verifyPairCLI(t, f, 0)
		})
	}
}

func changePublishedFile(t *testing.T, path, change string) error {
	t.Helper()
	switch change {
	case "swap":
		writeBreakerFixture(t, path+".other", "replacement")

		return os.Rename(path+".other", path)
	case "truncate":
		return os.Truncate(path, 0)
	case "overwrite":
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, err = file.WriteAt([]byte{0}, 0)

		return errors.Join(err, file.Close())
	case "mode":
		return os.Chmod(path, fsio.DefaultConfigMode)
	default:
		return os.ErrInvalid
	}
}

func TestSignedPairCleanupFailure(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	var foreign string
	rename := func(dir *os.Root, src, dst string) error {
		if dst != "manifest" {
			return dir.Rename(src, dst)
		}
		foreign = filepath.Join(dir.Name(), src)
		writeBreakerFixture(t, foreign+".other", "replacement")
		if err := dir.Rename(src+".other", src); err != nil {
			t.Fatal(err)
		}

		return os.ErrPermission
	}
	ops := pairOps{rename: rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
	err := f.writeSignedOutput(t.Context(), secondFeed, ops)
	if !errors.Is(err, os.ErrPermission) || !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("expected publication and cleanup errors: %v", err)
	}
	if string(pairBytes(t, foreign)) != "replacement" {
		t.Fatal("cleanup deleted or changed the replacement")
	}
	verifyPairCLI(t, f, 0)
}

func TestSignedPairSyncFailureAfterCommit(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	var synced []string
	syncDir := func(dir *os.Root) error {
		synced = append(synced, filepath.Clean(dir.Name()))

		return syscall.EIO
	}
	ops := pairOps{rename: (*os.Root).Rename, syncDir: syncDir, syncFile: (*os.File).Sync}
	err := f.writeSignedOutput(t.Context(), secondFeed, ops)
	if !errors.Is(err, syscall.EIO) || errors.Is(err, errFeedRollback) {
		t.Fatalf("directory sync failure: %v", err)
	}
	if len(synced) != 2 || synced[0] != filepath.Dir(f.TargetOutput) || synced[1] != filepath.Dir(f.ManifestOut) {
		t.Fatalf("synced directories: %v", synced)
	}
	if string(pairBytes(t, f.TargetOutput)) != secondFeed+"\n" {
		t.Fatal("sync failure reverted a committed feed")
	}
	verifyPairCLI(t, f, 0)
}

func TestSignedPairSyncFailureAfterRollback(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	ops := pairOps{
		rename: func(dir *os.Root, src, dst string) error {
			if dst == filepath.Base(f.ManifestOut) {
				return os.ErrPermission
			}

			return dir.Rename(src, dst)
		},
		syncDir:  func(*os.Root) error { return syscall.EIO },
		syncFile: (*os.File).Sync,
	}
	err := f.writeSignedOutput(t.Context(), secondFeed, ops)
	if !errors.Is(err, os.ErrPermission) || !errors.Is(err, syscall.EIO) || !errors.Is(err, errFeedRollback) {
		t.Fatalf("missing publication or rollback sync error: %v", err)
	}
	if string(pairBytes(t, f.TargetOutput)) != firstFeed+"\n" {
		t.Fatal("previous feed not restored before sync")
	}
	verifyPairCLI(t, f, 0)
}

func TestSignedPairLeavesReusedStagingNames(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	var reused []string
	rename := func(dir *os.Root, src, dst string) error {
		if err := dir.Rename(src, dst); err != nil {
			return err
		}
		if err := dir.WriteFile(src, []byte("other"), fsio.SecretFileMode); err != nil {
			t.Fatal(err)
		}
		reused = append(reused, filepath.Join(dir.Name(), src))

		return nil
	}
	ops := pairOps{rename: rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
	if err := f.writeSignedOutput(t.Context(), firstFeed, ops); err != nil {
		t.Fatal(err)
	}
	if len(reused) != 2 {
		t.Fatalf("expected two renames, got %v", reused)
	}
	for _, name := range reused {
		if string(pairBytes(t, name)) != "other" {
			t.Fatalf("cleanup changed %s", name)
		}
	}
	verifyPairCLI(t, f, 0)
}

func TestSignedPairSnapshotFailsBeforePublication(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	f.ManifestOut = filepath.Join(filepath.Dir(f.TargetOutput), "manifest")
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	dir, base, err := fsio.OpenParent(f.TargetOutput)
	if err != nil {
		t.Fatal(err)
	}
	defer fsio.CloseQuietly(dir)
	feed := &pairFile{dir: dir, base: base}
	signed := &pairFile{dir: dir, base: "manifest"}
	ops := defaultPairOps()
	if err = ops.stagePair(feed, signed, []byte(secondFeed), []byte("manifest")); err != nil {
		t.Fatal(err)
	}
	const previous = ".georoute-prev-occupied"
	collision := filepath.Join(dir.Name(), previous+"-manifest")
	if writeErr := os.WriteFile(collision, []byte("occupied"), fsio.SecretFileMode); writeErr != nil {
		t.Fatal(writeErr)
	}
	for _, name := range []string{filepath.Base(collision), previous} {
		if commitErr := ops.commitPair(t.Context(), feed, signed, name); !errors.Is(commitErr, os.ErrExist) {
			t.Fatalf("snapshot collision for %s: %v", name, commitErr)
		}
		assertMissing(t, filepath.Join(dir.Name(), previous))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err = ops.commitPair(ctx, feed, signed, "canceled"); !errors.Is(err, context.Canceled) {
		t.Fatalf("commit with canceled context: %v", err)
	}
	assertMissing(t, filepath.Join(dir.Name(), "canceled"))
	assertMissing(t, filepath.Join(dir.Name(), "canceled-manifest"))
	if feed.staged == "" || signed.staged == "" {
		t.Fatal("published a staged file after cancellation")
	}
	if string(pairBytes(t, collision)) != "occupied" || string(pairBytes(t, f.TargetOutput)) != firstFeed+"\n" {
		t.Fatal("snapshot collision overwrote an existing file")
	}
	verifyPairCLI(t, f, 0)
}

func TestSignedPairFailurePreservesGeneration(t *testing.T) {
	t.Parallel()
	steps := []string{"sign", "stage feed", "stage manifest", "sync manifest", "publish feed", "publish manifest"}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			f := signedPairFlags(t)
			if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{f.TargetOutput, f.ManifestOut} {
				if err := os.Chmod(path, fsio.SecretFileMode); err != nil {
					t.Fatal(err)
				}
			}
			raw := pairBytes(t, f.ManifestOut)
			if err := failPairPublication(t, f, step); err == nil {
				t.Fatalf("%s succeeded", step)
			}
			if string(pairBytes(t, f.TargetOutput)) != firstFeed+"\n" || !bytes.Equal(raw, pairBytes(t, f.ManifestOut)) {
				t.Fatal("previous generation changed")
			}
			verifyPairCLI(t, f, 0)
			for _, path := range []string{f.TargetOutput, f.ManifestOut} {
				if info, err := os.Stat(path); err != nil || info.Mode() != fsio.SecretFileMode {
					t.Fatalf("mode changed: %v, err=%v", info, err)
				}
				if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
					t.Fatalf("staging residue: %v, err=%v", entries, err)
				}
			}
		})
	}
}

func failPairPublication(t *testing.T, f *Flags, step string) error {
	t.Helper()
	writer := *f
	switch step {
	case "sign":
		return writer.WriteSignedOutput(t.Context(), "{")
	case "sync manifest":
		syncs := 0
		syncFile := func(tmp *os.File) error {
			syncs++
			if syncs == 2 {
				return syscall.EIO
			}

			return tmp.Sync()
		}
		rename := func(*os.Root, string, string) error {
			t.Error("rename attempted after staging failure")

			return os.ErrInvalid
		}
		ops := pairOps{rename: rename, syncDir: fsio.SyncParent, syncFile: syncFile}
		err := writer.writeSignedOutput(t.Context(), secondFeed, ops)
		if !errors.Is(err, syscall.EIO) || !strings.Contains(err.Error(), "stage manifest: sync tmp") {
			t.Fatalf("missing manifest sync failure: %v", err)
		}

		return err
	case "stage feed", "stage manifest":
		path := &writer.TargetOutput
		if step == "stage manifest" {
			path = &writer.ManifestOut
		}
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(*path, link); err != nil {
			t.Fatal(err)
		}
		*path = link
		err := writer.WriteSignedOutput(t.Context(), secondFeed)
		if !errors.Is(err, fsio.ErrArtifact) {
			t.Fatalf("expected unsafe staging path: %v", err)
		}

		return err
	default:
		rename := func(dir *os.Root, src, dst string) error {
			if step == "publish feed" {
				assertStagedPair(t, f, filepath.Join(dir.Name(), src))

				return os.ErrPermission
			}
			if dst == filepath.Base(writer.ManifestOut) {
				if string(pairBytes(t, writer.TargetOutput)) != secondFeed+"\n" {
					t.Fatal("manifest rename attempted before feed publication")
				}

				return os.ErrPermission
			}

			return dir.Rename(src, dst)
		}
		ops := pairOps{rename: rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
		err := writer.writeSignedOutput(t.Context(), secondFeed, ops)
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("missing rename error: %v", err)
		}

		return err
	}
}

func assertStagedPair(t *testing.T, f *Flags, feed string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(f.ManifestOut), ".georoute-tmp-*"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected one staged manifest before feed rename: %v, err=%v", matches, err)
	}
	reader := f.ArtifactFlags
	reader.VerifyFeed, reader.VerifyManifest = feed, matches[0]
	if verifyErr := reader.VerifySignedFeed(); verifyErr != nil {
		t.Fatalf("staged pair: %v", verifyErr)
	}
	if string(pairBytes(t, feed)) != secondFeed+"\n" {
		t.Fatal("wrong staged feed")
	}
}

func TestSignedPairRollback(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	var snapshot string
	rename := func(dir *os.Root, src, dst string) error {
		switch {
		case dst == filepath.Base(f.ManifestOut):
			return os.ErrPermission
		case strings.HasPrefix(src, ".georoute-prev-"):
			snapshot = filepath.Join(dir.Name(), src)

			return os.ErrInvalid
		default:
			return dir.Rename(src, dst)
		}
	}
	ops := pairOps{rename: rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
	if err := f.writeSignedOutput(t.Context(), firstFeed, ops); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("initial publish: %v", err)
	}
	assertMissing(t, f.TargetOutput)
	assertMissing(t, f.ManifestOut)
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	err := f.writeSignedOutput(t.Context(), secondFeed, ops)
	if !errors.Is(err, os.ErrPermission) || !errors.Is(err, os.ErrInvalid) || !errors.Is(err, errFeedRollback) {
		t.Fatalf("missing publish or rollback error: %v", err)
	}
	if string(pairBytes(t, snapshot)) != firstFeed+"\n" {
		t.Fatal("lost previous feed after failed rollback")
	}
	verifyPairCLI(t, f, 1)
}

func TestVerifyRejectsMixedGenerations(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	firstManifest := pairBytes(t, f.ManifestOut)
	if err := f.WriteSignedOutput(t.Context(), secondFeed); err != nil {
		t.Fatal(err)
	}
	verifyPairCLI(t, f, 0)
	if err := fsio.AtomicWrite(f.TargetOutput, []byte(firstFeed+"\n")); err != nil {
		t.Fatal(err)
	}
	verifyPairCLI(t, f, 1)
	if err := fsio.AtomicWrite(f.ManifestOut, firstManifest); err != nil {
		t.Fatal(err)
	}
	verifyPairCLI(t, f, 0)
	if err := fsio.AtomicWrite(f.TargetOutput, []byte(secondFeed+"\n")); err != nil {
		t.Fatal(err)
	}
	verifyPairCLI(t, f, 1)
}

func TestConcurrentSignedPairReader(t *testing.T) {
	t.Parallel()
	f := signedPairFlags(t)
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	for generation := range 16 {
		candidate := fmt.Sprintf(`{"generation":%d,"prefix":"203.0.113.0/24"}`, generation)
		mid := make(chan struct{})
		resume := make(chan struct{})
		done := make(chan error)
		go func() {
			rename := func(dir *os.Root, src, dst string) error {
				if dst == filepath.Base(f.ManifestOut) {
					close(mid)
					<-resume
				}

				return dir.Rename(src, dst)
			}
			ops := pairOps{rename: rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
			done <- f.writeSignedOutput(t.Context(), candidate, ops)
		}()
		select {
		case err := <-done:
			t.Fatalf("generation %d missed manifest rename: %v", generation, err)
		case <-mid:
		}
		tornErr := f.VerifySignedFeed()
		close(resume)
		racingErr := f.VerifySignedFeed()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !errors.Is(tornErr, manifest.ErrInvalid) {
			t.Fatalf("uncommitted generation %d: expected a mismatch, got %v", generation, tornErr)
		}
		if racingErr != nil && !errors.Is(racingErr, manifest.ErrInvalid) {
			t.Fatalf("unexpected verification failure: %v", racingErr)
		}
		if err := f.VerifySignedFeed(); err != nil || string(pairBytes(t, f.TargetOutput)) != candidate+"\n" {
			t.Fatalf("generation %d did not commit: %v", generation, err)
		}
	}
}

const (
	ndjsonFeed = `{"record":"header"}
{"record":"policy"}
{"record":"trailer"}
`
	ocservMetadata = "# georoute target=ocserv schema=1 country=UZ group=uz-split expansion=0\n"
	ocservRoute    = "route = 192.0.2.0/25"
	ocservFeed     = ocservMetadata + ocservRoute
)

func TestOfflineManifestDomain(t *testing.T) {
	for _, tc := range []struct {
		target, schema, format string
		domain                 manifest.Domain
		feed                   string
	}{
		{TargetGoBGPFeed, "", "", manifest.DomainGoBGPV1, firstFeed},
		{TargetGoBGPFeed, "", "json", manifest.DomainGoBGPV1, firstFeed},
		{TargetGoBGPFeed, "1", "", manifest.DomainGoBGPV1, firstFeed},
		{TargetGoBGPFeed, "1", "json", manifest.DomainGoBGPV1, firstFeed},
		{TargetGoBGPFeed, "2", "", manifest.DomainGoBGPV2JSON, validV2(t, "json")},
		{TargetGoBGPFeed, "2", "json", manifest.DomainGoBGPV2JSON, validV2(t, "json")},
		{TargetGoBGPFeed, "2", "ndjson", manifest.DomainGoBGPV2NDJSON, validV2(t, "ndjson")},
		{TargetOcserv, "", "", manifest.DomainOcservV1, ocservFeed},
	} {
		t.Run(tc.target+"/"+tc.schema+"/"+tc.format, func(t *testing.T) {
			f := signedPairFlags(t)
			f.Target, f.GoBGPSchemaVersion, f.GoBGPFormat = tc.target, tc.schema, tc.format
			if err := f.WriteSignedOutput(t.Context(), tc.feed); err != nil {
				t.Fatal(err)
			}
			if err := f.verifyArtifact(tc.domain, ""); err != nil {
				t.Fatal(err)
			}
			if err := f.VerifySignedFeed(); err != nil {
				t.Fatal(err)
			}
			if tc.target == TargetOcserv {
				verifyPairCLI(t, f, 0, "--target="+tc.target)
				t.Setenv("GEOROUTE_TARGET", TargetOcserv)
				verifyPairCLI(t, f, 0)
				verifyPairCLI(t, f, 2, "--target=")

				return
			}
			want := 0
			if tc.schema == "" || tc.format == "" {
				want = 2
			}
			schema, format := "--gobgp-schema-version="+tc.schema, "--gobgp-format="+tc.format
			verifyPairCLI(t, f, want, "--target="+tc.target, schema, format)
			verifyPairCLI(t, f, 2, "--target=", schema, format)
			if tc.format == "ndjson" {
				t.Setenv("GEOROUTE_GOBGP_SCHEMA_VERSION", tc.schema)
				t.Setenv("GEOROUTE_GOBGP_FORMAT", tc.format)
				verifyPairCLI(t, f, 0)
			} else if tc.schema == "" && tc.format == "" {
				verifyPairCLI(t, f, 0)
				verifyPairCLI(t, f, 0, "--target="+tc.target)
			}
		})
	}
}

func TestOfflineV2Country(t *testing.T) {
	for _, format := range []string{"json", formatNDJSON} {
		t.Run(format, func(t *testing.T) {
			f := signedPairFlags(t)
			f.GoBGPSchemaVersion, f.GoBGPFormat = "2", format
			const schema = "--gobgp-schema-version=2"
			wire := "--gobgp-format=" + format
			feed := validV2Country(t, format, "UZ")
			if err := f.WriteSignedOutput(t.Context(), feed); err != nil {
				t.Fatal(err)
			}
			verifyPairCLI(t, f, 0, schema, wire)
			verifyPairCLI(t, f, 0, schema, wire, "--country=UZ")
			verifyPairCLI(t, f, 1, schema, wire, "--country=KZ")
			verifyPairCLI(t, f, 2, schema, wire, "--country=U1")
			verifyPairCLI(t, f, 2, schema, wire, "--country=")
			f.Country = "kz"
			if err := f.VerifySignedFeed(); !errors.Is(err, gobgp.ErrFeed) {
				t.Fatalf("country mismatch: %v", err)
			}
			if err := f.WriteSignedOutput(t.Context(), validV2Country(t, format, "KZ")); err != nil {
				t.Fatal(err)
			}
			verifyPairCLI(t, f, 0, schema, wire)
			verifyPairCLI(t, f, 1, schema, wire, "--country=UZ")
			t.Setenv("GEOROUTE_COUNTRY", "UZ")
			verifyPairCLI(t, f, 1, schema, wire)
			verifyPairCLI(t, f, 0, schema, wire, "--country=kz")
		})
	}
}

func TestInvalidOfflineManifestDomain(t *testing.T) {
	f := signedPairFlags(t)
	f.KeyFile = filepath.Join(t.TempDir(), "missing")
	verifyPairCLI(t, f, 2, "--target=")
	for _, tc := range []struct{ target, schema, format string }{
		{TargetGoBGPFeed, "", "ndjson"},
		{TargetGoBGPFeed, "1", "ndjson"},
		{TargetGoBGPFeed, "3", "json"},
		{TargetGoBGPFeed, "2", "unknown"},
		{TargetOcserv, "", "json"},
		{TargetOcserv, "1", ""},
		{TargetOcserv, "1", "ndjson"},
		{TargetOcserv, "2", ""},
		{TargetFRR, "", ""},
		{TargetIOSXE, "", ""},
		{TargetFile, "", ""},
		{"unknown", "", ""},
	} {
		f.Target, f.GoBGPSchemaVersion, f.GoBGPFormat = tc.target, tc.schema, tc.format
		if err := f.VerifySignedFeed(); !errors.Is(err, ErrInvalidStartup) {
			t.Errorf("%v: expected configuration error before file access, got %v", tc, err)
		}
		opts := []string{"--target=" + tc.target}
		if tc.schema != "" {
			opts = append(opts, "--gobgp-schema-version="+tc.schema)
		}
		if tc.format != "" {
			opts = append(opts, "--gobgp-format="+tc.format)
		}
		verifyPairCLI(t, f, 2, opts...)
	}
	for _, opt := range []string{"--gobgp-schema-version=", "--gobgp-format="} {
		verifyPairCLI(t, f, 2, "--target=ocserv", opt)
		live := testFeedFlags(t)
		fs := flag.NewFlagSet("startup", flag.ContinueOnError)
		RegisterFeedFlags(fs, &live)
		if err := fs.Parse([]string{opt}); err != nil {
			t.Fatal(err)
		}
		if err := validateStartup(&live, fs); !errors.Is(err, ErrInvalidStartup) {
			t.Errorf("startup with %s: %v", opt, err)
		}
	}
}

func TestOcservArtifactLimit(t *testing.T) {
	t.Parallel()
	const limit = 1 << 20
	f := signedPairFlags(t)
	f.Target = TargetOcserv
	const lineSize = len("\nno-route = 2001:db8:1000::/48")
	const remaining = limit - len(ocservFeed) - 1
	var b strings.Builder
	b.Grow(limit)
	b.WriteString(strings.Replace(ocservFeed, "uz-split", "uz-split"+strings.Repeat("x", remaining%lineSize), 1))
	for i := range remaining / lineSize {
		fmt.Fprintf(&b, "\nno-route = 2001:db8:%x::/48", 0x1000+i)
	}
	profile := b.String()
	if err := f.WriteSignedOutput(t.Context(), profile); err != nil {
		t.Fatal(err)
	}
	if got := pairBytes(t, f.TargetOutput); len(got) != limit || got[limit-1] != '\n' {
		t.Fatalf("expected %d bytes including LF, got %d", limit, len(got))
	}
	if err := f.VerifySignedFeed(); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"x", "x\n"} {
		if err := f.WriteSignedOutput(t.Context(), profile+suffix); !errors.Is(err, gobgp.ErrFeed) {
			t.Fatalf("oversized publication with suffix %q: %v", suffix, err)
		}
	}
	if err := f.VerifySignedFeed(); err != nil {
		t.Fatalf("previous pair: %v", err)
	}
	if err := os.WriteFile(f.TargetOutput, []byte(profile+"x\n"), fsio.SecretFileMode); err != nil {
		t.Fatal(err)
	}
	if err := f.VerifySignedFeed(); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("oversized verification: %v", err)
	}
}

func TestTargetOutputTrailingLF(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	for _, tc := range []struct {
		target, schema, format string
		candidate, want        string
	}{
		{TargetGoBGPFeed, "", "", firstFeed, "{\"prefix\":\"192.0.2.0/24\"}\n"},
		{TargetGoBGPFeed, "2", "json", validV2(t, "json") + "\n", validV2(t, "json") + "\n"},
		{TargetGoBGPFeed, "2", "ndjson", validV2(t, "ndjson"), validV2(t, "ndjson")},
		{TargetOcserv, "", "", ocservFeed + "\n", ocservFeed + "\n"},
	} {
		t.Run(tc.target+"/"+tc.schema+"/"+tc.format, func(t *testing.T) {
			stdout := captureStdout(t)
			unsigned := filepath.Join(t.TempDir(), "unsigned")
			for _, path := range []string{unsigned, TargetOutputStdout} {
				if err := WriteTargetOutput(t.Context(), path, tc.candidate, nil); err != nil {
					t.Fatal(err)
				}
			}
			f := signedPairFlags(t)
			f.Target, f.GoBGPSchemaVersion, f.GoBGPFormat = tc.target, tc.schema, tc.format
			if err := f.WriteSignedOutput(t.Context(), tc.candidate); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{stdout.Name(), unsigned, f.TargetOutput} {
				got := pairBytes(t, path)
				if bytes.HasSuffix(got, []byte("\n\n")) || string(got) != tc.want {
					t.Errorf("%s: got %q, want %q", path, got, tc.want)
				}
			}
			if err := f.VerifySignedFeed(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTargetOutputRejectsInvalidFraming(t *testing.T) {
	stdout := captureStdout(t)
	unsigned := filepath.Join(t.TempDir(), "unsigned")
	f := signedPairFlags(t)
	for _, candidate := range []string{"", "\n", "\n\n", firstFeed + "\n\n"} {
		for _, path := range []string{unsigned, TargetOutputStdout} {
			if err := WriteTargetOutput(t.Context(), path, candidate, nil); !errors.Is(err, gobgp.ErrFeed) {
				t.Errorf("%s: expected framing error for %q, got %v", path, candidate, err)
			}
		}
		if err := f.WriteSignedOutput(t.Context(), candidate); !errors.Is(err, gobgp.ErrFeed) {
			t.Errorf("signed output: expected framing error for %q, got %v", candidate, err)
		}
		assertMissing(t, unsigned)
		assertMissing(t, f.TargetOutput)
		assertMissing(t, f.ManifestOut)
		if got := pairBytes(t, stdout.Name()); len(got) != 0 {
			t.Fatalf("unexpected stdout %q", got)
		}
	}
}

func TestRejectIncompatibleFeedFlagsAndUnsupportedTarget(t *testing.T) {
	t.Parallel()
	f := testFeedFlags(t)
	f.ApplyDefaults()
	for _, tc := range []struct {
		want                   error
		target, schema, format string
	}{
		{ErrInvalidStartup, TargetGoBGPFeed, "2", "json"},
		{ErrInvalidStartup, TargetGoBGPFeed, "2", "ndjson"},
		{ErrInvalidStartup, TargetGoBGPFeed, "1", "ndjson"},
		{ErrUnsupportedTarget, TargetOcserv, "", ""},
	} {
		f.Target, f.GoBGPSchemaVersion, f.GoBGPFormat = tc.target, tc.schema, tc.format
		if err := ValidateStartup(f); !errors.Is(err, tc.want) {
			t.Errorf("startup %v: %v", tc, err)
		}
		if candidate, err := renderTargetCandidate(&f, &targetCovers{}); candidate != "" || !errors.Is(err, tc.want) {
			t.Errorf("render %v: %q, %v", tc, candidate, err)
		}
	}
}

func TestSingleSourceRejectsIncompatibleFlagsAndUnsupportedTarget(t *testing.T) {
	t.Parallel()
	f := testFeedFlags(t)
	f.ApplyDefaults()
	f.Multi.GoBGPPolicyFilter = "201"
	if err := ValidateStartup(f); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("RIPE policy filter: %v", err)
	}
	f.Multi.GoBGPPolicyFilter = ""
	f.GoBGPSchemaVersion = "2"
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("schema v2 with v1 community and next hop: %v", err)
	}
	f.GoBGPSchemaVersion = ""
	f.Target = TargetOcserv
	if err := ValidateStartup(f); !errors.Is(err, ErrUnsupportedTarget) {
		t.Fatalf("unsupported live target: %v", err)
	}
}
