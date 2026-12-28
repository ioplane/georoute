package app

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/frr"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/iosxe"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/telemetry"
)

func TestBreakerStartup(t *testing.T) {
	for _, arg := range []string{
		"state-dir=/var/lib/georoute/circuit-breaker", "max-drop-ratio=1/10", "max-churn-ratio=",
		"max-baseline-age=0", "cold-start=fail", "override=false",
	} {
		t.Run("disabled-"+arg, func(t *testing.T) {
			assertConfigRejected(t, "--circuit-breaker-"+arg)
			name, value, _ := strings.Cut(arg, "=")
			t.Setenv(FlagEnvName("circuit-breaker-"+name), value)
			assertConfigRejected(t, "--circuit-breaker=false")
		})
	}
	for _, arg := range []string{
		"state-dir=", "state-dir= ", "cold-start=", "cold-start=allow", "max-baseline-age=-1s",
		"max-baseline-age=bad", "max-drop-ratio=", "max-drop-ratio=0.1", "max-drop-ratio=2/1",
		"max-drop-ratio=1/0", "max-drop-ratio=-1/10", "max-churn-ratio=0.1", "max-churn-ratio=-1/1",
		"max-churn-ratio=1/00", "override=maybe",
	} {
		t.Run("invalid-"+arg, func(t *testing.T) {
			assertConfigRejected(t, "--circuit-breaker", "--circuit-breaker-"+arg)
			name, value, _ := strings.Cut(arg, "=")
			t.Setenv(FlagEnvName("circuit-breaker-"+name), value)
			assertConfigRejected(t, "--circuit-breaker")
		})
	}
	assertConfigRejected(t, "--circuit-breaker=maybe")
	assertConfigRejected(t, "--circuit-breaker", "--circuit-breaker-override", "--refresh-interval=1m")
	t.Setenv("GEOROUTE_CIRCUIT_BREAKER_OVERRIDE", "true")
	assertConfigRejected(t, "--circuit-breaker", "--refresh-interval=1m")
	t.Setenv("GEOROUTE_CIRCUIT_BREAKER", "maybe")
	assertConfigRejected(t)
}

func TestBreakerEnvironment(t *testing.T) {
	t.Parallel()
	var f Flags
	fs := flag.NewFlagSet("breaker", flag.ContinueOnError)
	RegisterMainFlags(fs, &f, new(bool))
	b := &f.Breaker
	if b.Enabled || b.Override || b.MaxBaselineAge != 0 || b.MaxChurnRatio != nil || b.ColdStart != "fail" ||
		b.MaxDropRatio.String() != "1/10" || b.StateDir != "/var/lib/georoute/circuit-breaker" {
		t.Fatalf("defaults: %+v", b)
	}
	if err := fs.Parse([]string{"--circuit-breaker-max-drop-ratio=1/3"}); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"GEOROUTE_CIRCUIT_BREAKER":                  "true",
		"GEOROUTE_CIRCUIT_BREAKER_STATE_DIR":        t.TempDir(),
		"GEOROUTE_CIRCUIT_BREAKER_MAX_DROP_RATIO":   "bad",
		"GEOROUTE_CIRCUIT_BREAKER_MAX_CHURN_RATIO":  "5/2",
		"GEOROUTE_CIRCUIT_BREAKER_MAX_BASELINE_AGE": "1h",
		"GEOROUTE_CIRCUIT_BREAKER_COLD_START":       "seed",
		"GEOROUTE_CIRCUIT_BREAKER_OVERRIDE":         "true",
	}
	if err := ApplyEnvLookup(fs, func(k string) (string, bool) {
		v, ok := env[k]

		return v, ok
	}); err != nil {
		t.Fatal(err)
	}
	f.ApplyDefaults()
	if err := ValidateStartup(f); err != nil {
		t.Fatal(err)
	}
	if !b.Enabled || !b.Override || b.MaxBaselineAge != time.Hour || b.MaxChurnRatio.String() != "5/2" ||
		b.MaxDropRatio.String() != "1/3" || b.ColdStart != "seed" || b.StateDir != env["GEOROUTE_CIRCUIT_BREAKER_STATE_DIR"] {
		t.Fatalf("environment: %+v", b)
	}
}

func TestBreakerOfflineValidation(t *testing.T) {
	for _, opt := range []string{"max-baseline-age=-1s", "cold-start=allow", "max-drop-ratio=2/1", "override=true"} {
		t.Run(opt, func(t *testing.T) {
			name, value, _ := strings.Cut("circuit-breaker-"+opt, "=")
			for _, pair := range [][2]string{
				{"--diff-prev=prev", "--diff-next=next"},
				{"--verify-manifest=manifest", "--verify-feed=feed"},
			} {
				args := []string{pair[0], pair[1], "--circuit-breaker", "--refresh-interval=1m", "--" + name + "=" + value}
				assertConfigRejected(t, args...)
				t.Setenv(FlagEnvName(name), value)
				assertConfigRejected(t, args[:4]...)
			}
		})
	}
	// A valid offline operation needs no target or baseline directory.
	path := filepath.Join(t.TempDir(), "prefixes")
	writeBreakerFixture(t, path, testPrefix1+"\n")
	args := []string{"--circuit-breaker", "--diff-prev=" + path, "--diff-next=" + path}
	if code := RunCLI(t.Context(), args, "test"); code != 0 {
		t.Fatalf("valid diff: exit %d", code)
	}
}

func TestBreakerPathCollisions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(alias, "state", "nested", "output")
	for _, arg := range []string{
		"--target-output=" + child, "--iosxe-ssh-key-file=" + child,
		"--sources-cache-dir=" + dir, "--sources-cache-dir=" + child, "--bgptools-cache-dir=" + state,
		"--bgptools-cache-dir=" + dir, "--frr-conf=" + state, "--bgptools-output=" + child,
	} {
		assertConfigRejected(t, "--circuit-breaker", "--circuit-breaker-state-dir="+state, arg)
	}
	f := breakerFlags(t, TargetGoBGPFeed)
	f.KeyFile, f.Breaker.StateDir = child, state
	const want = "invalid startup flag configuration: --manifest-key-file overlaps --circuit-breaker-state-dir"
	if err := f.CheckArtifactPaths(); !errors.Is(err, ErrInvalidStartup) || err.Error() != want {
		t.Fatalf("manifest key collision: got %v, want %s", err, want)
	}
	assertConfigRejected(t, "--target=gobgp-feed", "--circuit-breaker", "--circuit-breaker-state-dir="+state,
		"--manifest-key-file="+child)
	for _, name := range []string{"lock-file", "cache-file", "last-success-file"} {
		code := RunCLI(t.Context(), []string{
			"--circuit-breaker", "--circuit-breaker-state-dir=" + state, "--" + name + "=" + child,
			"--feed-url=://invalid", "--retry-attempts=1", "--dry-run",
		}, "test")
		if code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	assertMissing(t, state)
}

func TestBreakerRejectsRIPETempDirBeforeFetch(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	link, sub := filepath.Join(a, "link"), filepath.Join(b, "sub")
	for _, dir := range []string{sub, filepath.Join(b, "state")} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(sub, link); err != nil {
		t.Fatal(err)
	}
	f := breakerFlags(t, TargetFile)
	f.Breaker.StateDir = filepath.Join(a, "state")
	f.CacheFile = link + "/../state/feed.json.gz"
	f.LockFile = filepath.Join(a, "lock")
	assertRIPECacheRejected(t, f)
	assertMissing(t, f.Breaker.StateDir)
	assertMissing(t, f.CacheFile)
	f.CacheFile = link + "/../state/nested/feed.json.gz"
	assertPathConflict(t, f, "--cache-file", "--circuit-breaker-state-dir")

	if err := os.Symlink(filepath.Join(a, "missing"), filepath.Join(a, "dangling")); err != nil {
		t.Fatal(err)
	}
	f.CacheFile = link + "/../dangling/feed.json.gz"
	if err := f.CheckArtifactPaths(); !errors.Is(err, ErrInvalidStartup) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unresolved RIPE temporary directory: %v", err)
	}
	assertMissing(t, f.Breaker.StateDir)
}

func TestBreakerRejectsRIPERenameDirBeforeFetch(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	a := t.TempDir()
	link, existing := filepath.Join(a, "link"), filepath.Join(a, "existing")
	nested := filepath.Join(f.Breaker.StateDir, "nested")
	sub := filepath.Join(nested, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	writeBreakerFixture(t, existing, "previous")
	if err := os.Symlink(sub, link); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(nested, "feed.gz")
	if err := os.Symlink(existing, dest); err != nil {
		t.Fatal(err)
	}
	f.CacheFile = link + "/../feed.gz"
	f.LockFile = filepath.Join(a, "lock")
	assertRIPECacheRejected(t, f)
	if target, err := os.Readlink(dest); err != nil || target != existing {
		t.Fatalf("cache symlink changed: target=%q err=%v", target, err)
	}
	if string(pairBytes(t, existing)) != "previous" {
		t.Fatal("cache symlink target changed")
	}
}

func assertRIPECacheRejected(t *testing.T, f Flags) {
	t.Helper()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		if _, err := io.WriteString(w, minimalRipeBody); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	code := RunCLI(t.Context(), []string{
		"--target=file", "--mode=render", "--target-output=" + f.TargetOutput,
		"--circuit-breaker", "--circuit-breaker-cold-start=seed", "--circuit-breaker-state-dir=" + f.Breaker.StateDir,
		"--cache-file=" + f.CacheFile, "--lock-file=" + f.LockFile, "--feed-url=" + srv.URL, "--retry-attempts=1",
	}, "test")
	if got := requests.Load(); code != 2 || got != 0 {
		t.Fatalf("RIPE cache collision: exit %d, requests %d, want 2 and 0", code, got)
	}
	assertMissing(t, f.LockFile)
	assertMissing(t, f.TargetOutput)
	assertPathConflict(t, f, "--cache-file", "--circuit-breaker-state-dir")
}

func TestBreakerFRRSharedLockCollision(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := breakerFlags(t, TargetFRR)
	f.FRRConf, f.TargetMode = filepath.Join(dir, "frr.conf"), TargetModeApply
	conf := "--frr-conf=" + f.FRRConf
	lock := filepath.Join(dir, frr.SharedLockName)
	f.Breaker.StateDir = lock
	assertPathConflict(t, f, frr.SharedLockName, "--circuit-breaker-state-dir")
	assertConfigRejected(t, "--target=frr", conf, "--circuit-breaker", "--circuit-breaker-state-dir="+lock)
	assertConfigRejected(t, "--target=frr", conf, "--target-output="+lock)
	assertConfigRejected(t, "--target=frr", conf, "--iosxe-ssh-key-file="+lock)
	assertMissing(t, lock)
}

func TestBreakerFRRSharedLockAlias(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, parent := range []string{dir, filepath.Join(dir, "missing", "nested")} {
		f := breakerFlags(t, TargetFRR)
		f.TargetMode = TargetModeApply
		f.FRRConf = filepath.Join(parent, "frr.conf")
		f.LockFile = filepath.Join(dir, "run.lock")
		f.FeedURL = "://invalid"
		lock := filepath.Join(parent, frr.SharedLockName)
		f.Breaker.StateDir = lock
		// Model a bind mount: only the canonical prefix changes, the ancestor inode stays the same.
		alias, err := (artifactFile{flag: frrLockArtifact, path: lock}).resolve()
		if err != nil {
			t.Fatal(err)
		}
		alias.canonical = filepath.Join(t.TempDir(), alias.base)
		if err = f.checkBreakerPaths([]artifactPath{alias}); !errors.Is(err, ErrInvalidStartup) ||
			!strings.Contains(err.Error(), frr.SharedLockName) {
			t.Fatalf("accepted physical lock alias: %v", err)
		}
		// A case variant exercises the same parent-and-tail comparison through startup without a mount.
		f.Breaker.StateDir = filepath.Join(parent, strings.ToUpper(frr.SharedLockName))
		assertPathConflict(t, f, frr.SharedLockName, breakerDirFlag)
		if code := ExecuteRuntime(t.Context(), f, "test", discardLogger()); code != 2 {
			t.Fatalf("lock alias: exit %d", code)
		}
		assertMissing(t, f.LockFile)
		assertMissing(t, lock)
	}
}

func TestBreakerPhysicalStateDir(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	sub, link := filepath.Join(b, "sub"), filepath.Join(a, "link")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sub, link); err != nil {
		t.Fatal(err)
	}
	assertConfigRejected(t, "--circuit-breaker", "--circuit-breaker-state-dir="+link)
	assertConfigRejected(t, "--circuit-breaker", "--circuit-breaker-state-dir="+link+"/missing/../state")
	f := telemetryFlags(t)
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	f.Breaker.StateDir = filepath.Join(b, "state")
	path := putBaseline(t, f, "203.0.113.0/24", time.Unix(1, 0))
	before := pairBytes(t, path)
	physical := f
	f.Breaker.StateDir = link + "/../state"
	conflict := f
	conflict.TargetOutput = filepath.Join(b, "state", "feed")
	assertPathConflict(t, conflict, "--target-output", "--circuit-breaker-state-dir")
	err := Run(t.Context(), f, "test", discardLogger(), nil)
	if !errors.Is(err, errBreakerBlocked) || !strings.Contains(err.Error(), "drop_ratio_exceeded") {
		t.Fatalf("physical baseline not evaluated: %v", err)
	}
	if !bytes.Equal(before, pairBytes(t, path)) {
		t.Fatal("blocked candidate advanced the baseline")
	}
	assertMissing(t, f.TargetOutput)
	f.Breaker.Override = true
	if err = Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	checkBaseline(t, physical, "ipv4", "aggregate", testPrefix1+"\n"+testPrefix2)
	assertMissing(t, filepath.Join(a, "state"))
	if err = f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(link, link+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(a, link); err != nil {
		t.Fatal(err)
	}
	if err = f.CheckArtifactPaths(); !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("accepted redirected state directory: %v", err)
	}
}

func breakerFlags(t *testing.T, target string) Flags {
	t.Helper()
	dir := t.TempDir()
	f := Flags{Country: "ru", Target: target, TargetMode: TargetModeRender, TargetOutput: filepath.Join(dir, "out")}
	f.Breaker = BreakerFlags{
		StateDir:     filepath.Join(dir, "state"),
		MaxDropRatio: big.NewRat(1, 10),
		ColdStart:    "seed",
		Enabled:      true,
	}
	f.ApplyDefaults()

	return f
}

func breakerPath(t *testing.T, f Flags, family, policy string) string {
	t.Helper()
	key := cover.BreakerKey{
		Country:  strings.ToUpper(f.Country),
		Target:   f.Target,
		Instance: cover.DefaultBreakerInstance,
		Family:   family,
		Policy:   policy,
	}
	name, err := key.FileName()
	if err != nil {
		t.Fatal(err)
	}

	dir, err := fsio.CanonicalPath(f.Breaker.StateDir)
	if err != nil {
		t.Fatal(err)
	}

	return filepath.Join(dir, name)
}

func writeBreakerFixture(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func putBaseline(t *testing.T, f Flags, prefix string, when time.Time) string {
	t.Helper()
	key := f.breakerThresholds().Key
	base, err := cover.NewBreakerBaseline(key, feedPrefixes(t, prefix), when)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	path := breakerPath(t, f, key.Family, key.Policy)
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	writeBreakerFixture(t, path, string(raw))

	return path
}

func checkBaseline(t *testing.T, f Flags, family, policy, want string) {
	t.Helper()
	path := breakerPath(t, f, family, policy)
	key := f.breakerThresholds().Key
	key.Family, key.Policy = family, policy
	b, err := cover.ParseBaseline(pairBytes(t, path), key)
	if err != nil || cover.RenderLines(b.Prefixes) != want {
		t.Fatalf("baseline %v: %+v, %v, want %s", key, b, err, want)
	}
}

func TestBreakerSwapAfterStartup(t *testing.T) {
	t.Parallel()
	f := telemetryFlags(t)
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	path := putBaseline(t, f, "203.0.113.0/24", time.Unix(1, 0))
	if err := validateStartup(&f, nil); err != nil {
		t.Fatal(err)
	}
	replaceBreakerDir(t, f.Breaker.StateDir)
	if code := ExecuteRuntime(t.Context(), f, "test", discardLogger()); code != 2 {
		t.Fatalf("exit %d after startup directory replacement, want 2", code)
	}
	for _, name := range []string{path, f.LockFile, f.CacheFile, f.TargetOutput, f.LastSuccessFile} {
		assertMissing(t, name)
	}
}

func replaceBreakerDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestBreakerSeedWithSharedCacheParent(t *testing.T) {
	t.Parallel()
	f := telemetryFlags(t)
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	parent := filepath.Join(t.TempDir(), "new")
	f.CacheFile = filepath.Join(parent, "feed.json.gz")
	f.Breaker.StateDir = filepath.Join(parent, "state")
	if err := validateStartup(&f, nil); err != nil {
		t.Fatal(err)
	}
	assertMissing(t, parent)
	if code := ExecuteRuntime(t.Context(), f, "test", discardLogger()); code != 0 {
		t.Fatalf("first seed with shared cache parent: exit %d", code)
	}
	if len(pairBytes(t, f.CacheFile)) == 0 || len(pairBytes(t, f.LastSuccessFile)) == 0 {
		t.Fatal("missing cache or success marker")
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1+"\n"+testPrefix2)
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
}

func TestBreakerRejectsChangedSeedAncestor(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"ancestor", "symlink", "intermediate", "relocated"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			f := breakerFlags(t, TargetFile)
			ancestor := filepath.Join(t.TempDir(), "parent")
			if err := os.Mkdir(ancestor, 0o700); err != nil {
				t.Fatal(err)
			}
			parent := filepath.Join(ancestor, "new")
			f.Breaker.StateDir = filepath.Join(parent, "state")
			if err := f.CheckArtifactPaths(); err != nil {
				t.Fatal(err)
			}
			if change == "ancestor" {
				replaceBreakerDir(t, ancestor)
			}
			if change == "symlink" {
				if err := os.Symlink(t.TempDir(), parent); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Mkdir(parent, 0o750); err != nil {
				t.Fatal(err)
			}
			if change == "intermediate" || change == "relocated" {
				if err := f.CheckArtifactPaths(); err != nil {
					t.Fatal(err)
				}
			}
			switch change {
			case "intermediate":
				replaceBreakerDir(t, parent)
			case "relocated":
				replaceBreakerDir(t, ancestor)
				if err := os.Rename(filepath.Join(ancestor+".old", "new"), parent); err != nil {
					t.Fatal(err)
				}
			}
			c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
			if err := runTarget(t.Context(), f, discardLogger(), nil, c); !errors.Is(err, ErrInvalidStartup) {
				t.Fatalf("accepted changed seed path: %v", err)
			}
			assertMissing(t, f.TargetOutput)
			assertMissing(t, f.Breaker.StateDir)
		})
	}
}

func TestBreakerRelocatedSeedRootDuringPersistence(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"before-prepare", "during-sync"} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			checkRelocatedSeedRoot(t, phase)
		})
	}
}

func checkRelocatedSeedRoot(t *testing.T, phase string) {
	t.Helper()
	f := telemetryFlags(t)
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	ancestor := filepath.Join(t.TempDir(), "parent")
	parent := filepath.Join(ancestor, "new")
	f.Breaker.StateDir = filepath.Join(parent, "state")
	if err := os.Mkdir(ancestor, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(parent, 0o750); err != nil {
		t.Fatal(err)
	}
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	batch, err := evaluateCovers(t.Context(), &f, discardLogger(), nil, c)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.close()
	relocate := func() {
		t.Helper()
		replaceBreakerDir(t, ancestor)
		if moveErr := os.Rename(filepath.Join(ancestor+".old", "new"), parent); moveErr != nil {
			t.Fatal(moveErr)
		}
	}
	syncParent := fsio.SyncParent
	if phase == "before-prepare" {
		relocate()
	} else {
		syncParent = func(root *os.Root) error {
			relocate()

			return fsio.SyncParent(root)
		}
	}
	err = persistBaselines(t.Context(), batch, syncParent)
	if !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), "ancestor changed") {
		t.Fatalf("accepted relocated seed root: %v", err)
	}
	if phase == "before-prepare" {
		assertMissing(t, f.Breaker.StateDir)
	} else {
		checkBaseline(t, f, "ipv4", "aggregate", testPrefix1)
		err = Run(t.Context(), f, "test", discardLogger(), nil)
		if !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), "ancestor changed") {
			t.Fatalf("next cycle accepted relocated seed root: %v", err)
		}
		assertMissing(t, f.CacheFile)
		assertMissing(t, f.TargetOutput)
	}
}

func TestBreakerColdStartDryRunAndLastSuccess(t *testing.T) {
	t.Parallel()
	f := telemetryFlags(t)
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	f.Breaker.ColdStart = "fail"
	f.DryRun = true
	run := func(want int) {
		t.Helper()
		if got := ExecuteRuntime(t.Context(), f, "test", discardLogger()); got != want {
			t.Fatalf("exit %d, want %d", got, want)
		}
	}
	run(1)
	f.Breaker.ColdStart = "seed"
	run(0)
	for _, path := range []string{f.LockFile, f.CacheFile, f.TargetOutput, f.LastSuccessFile, f.Breaker.StateDir} {
		assertMissing(t, path)
	}
	f.DryRun = false
	run(0)
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1+"\n"+testPrefix2)
	assertMissing(t, breakerPath(t, f, "ipv6", "aggregate"))
	path := breakerPath(t, f, "ipv4", "aggregate")
	for name, mode := range map[string]os.FileMode{path: 0o600, f.Breaker.StateDir: 0o700} {
		if info, err := os.Stat(name); err != nil || info.Mode().Perm() != mode {
			t.Fatalf("mode %s: %v, %v", name, info, err)
		}
	}
	writeBreakerFixture(t, path, "{}")
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	writeBreakerFixture(t, f.TargetOutput, "previous")
	f.Breaker.Override = true
	run(1)
	for _, name := range []string{f.LastSuccessFile, f.TargetOutput} {
		if got := string(pairBytes(t, name)); got != "previous" {
			t.Fatalf("changed %s: %q", name, got)
		}
	}
}

func assertBreakerTrips(t *testing.T, reg *prometheus.Registry, samples ...string) {
	t.Helper()
	const name = "georoute_circuit_breaker_trips_total"
	expected := "# HELP " + name + " Circuit breaker trips by target, family, policy and reason, including overrides.\n" +
		"# TYPE " + name + " counter\n" + name + strings.Join(samples, "\n"+name) + "\n"
	if err := testutil.GatherAndCompare(reg, strings.NewReader(expected), name); err != nil {
		t.Fatal(err)
	}
}

func TestBreakerOneshotOverride(t *testing.T) {
	t.Parallel()
	f := telemetryFlags(t)
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	f.Breaker.Override = true
	putBaseline(t, f, "203.0.113.0/24", time.Unix(1, 0))
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	reg := prometheus.NewRegistry()
	if code := executeRuntime(t.Context(), f, "test", logger, reg); code != 0 {
		t.Fatalf("oneshot exit %d: %s", code, log.String())
	}
	if !strings.Contains(log.String(), "overridden=true") || strings.Contains(log.String(), "health server listening") {
		t.Fatalf("unexpected oneshot log: %s", log.String())
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1+"\n"+testPrefix2)
	assertBreakerTrips(t, reg,
		`{country="ru",family="ipv4",policy="aggregate",reason="drop_ratio_exceeded",target="file"} 1`)
}

func TestBreakerEqualSizeReplacement(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	f.Force = true
	path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
	before := pairBytes(t, path)
	reg := prometheus.NewRegistry()
	m := telemetry.NewMetrics(reg, f.Country)
	var log bytes.Buffer
	logger := f.countryLogger(slog.New(slog.NewTextHandler(&log, nil)))
	covers := targetCovers{v4: feedPrefixes(t, testPrefix2)}
	for _, dry := range []bool{true, false} {
		f.DryRun = dry
		err := runTarget(t.Context(), f, logger, m, covers)
		if !errors.Is(err, errBreakerBlocked) || !bytes.Equal(before, pairBytes(t, path)) {
			t.Fatalf("dry=%t: baseline changed or wrong error: %v", dry, err)
		}
		assertMissing(t, f.TargetOutput)
	}
	f.Breaker.Override = true
	if err := runTarget(t.Context(), f, logger, m, covers); err != nil {
		t.Fatal(err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix2)
	for _, field := range []string{
		"country=ru", "target=file", "instance=default", "family=ipv4", "policy=aggregate", "state_file=" + path,
		"reason=drop_ratio_exceeded", "allowed=true", "overridden=true", "cold_start=false",
		"drop_ratio=1/1", "churn_ratio=2/1",
	} {
		if !strings.Contains(log.String(), field) {
			t.Errorf("missing %s in %s", field, log.String())
		}
	}
	assertBreakerTrips(t, reg,
		`{country="ru",family="ipv4",policy="aggregate",reason="drop_ratio_exceeded",target="file"} 3`)
}

func TestBreakerFRRConflictDuringPreflight(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFRR)
	dir := filepath.Dir(f.TargetOutput)
	f.FRRConf = filepath.Join(dir, "frr.conf")
	f.TargetMode = TargetModeApply
	f.FRRReloadMode, f.ReloadOK = frr.ReloadModeIncremental, true
	f.VtyshBinary = filepath.Join(dir, "test-vtysh-conflict")
	if err := os.Symlink(testVtyshPath(t, dir), f.VtyshBinary); err != nil {
		t.Fatal(err)
	}
	writeBreakerFixture(t, f.FRRConf, oldIncrementalConfig)
	path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
	if err := os.Link(path, f.VtyshBinary+".baseline"); err != nil {
		t.Fatal(err)
	}
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("expected baseline conflict after show running-config: %v", err)
	}
	if len(pairBytes(t, path)) != 0 || string(pairBytes(t, f.FRRConf)) != oldIncrementalConfig {
		t.Fatal("expected truncated baseline and unchanged frr.conf")
	}
}

func TestBreakerFRRFamiliesAndForce(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFRR)
	dir := filepath.Dir(f.TargetOutput)
	f.FRRConf = filepath.Join(dir, "frr.conf")
	f.TargetMode = TargetModeApply
	f.FRRReloadMode, f.ReloadOK = frr.ReloadModeIncremental, true
	f.VtyshBinary = testVtyshPath(t, dir)
	writeBreakerFixture(t, f.FRRConf, oldIncrementalConfig)
	dual := targetCovers{v4: feedPrefixes(t, testPrefix1), v6: feedPrefixes(t, testIPIntelV6)}
	if err := runTarget(t.Context(), f, discardLogger(), nil, dual); err != nil {
		t.Fatal(err)
	}
	checkBaseline(t, f, "ipv6", "aggregate", testIPIntelV6)
	before := pairBytes(t, f.FRRConf)
	f.Force, f.UpdateNft = true, true
	f.NftBinary = filepath.Join(dir, "test-nft")
	if err := os.Symlink(f.VtyshBinary, f.NftBinary); err != nil {
		t.Fatal(err)
	}
	for _, c := range []targetCovers{{v4: dual.v4}, {v6: dual.v6}} {
		err := runTarget(t.Context(), f, discardLogger(), nil, c)
		if !errors.Is(err, errBreakerBlocked) || !strings.Contains(err.Error(), "empty_next") {
			t.Fatalf("lost family: %v", err)
		}
		if !bytes.Equal(before, pairBytes(t, f.FRRConf)) {
			t.Fatal("blocked update changed FRR")
		}
		assertMissing(t, f.NftBinary+".called")
	}
	// An allowed candidate must reach the same nft spy.
	if err := runTarget(t.Context(), f, discardLogger(), nil, dual); err == nil {
		t.Fatal("expected nft snapshot failure")
	}
	if string(pairBytes(t, f.NftBinary+".called")) != "nft" {
		t.Fatal("allowed update did not invoke nft")
	}
	f.Force, f.UpdateNft, f.Breaker.Override = false, false, true
	path := putBaseline(t, f, testPrefix2, time.Unix(1, 0))
	old := pairBytes(t, path)
	f.VtyshBinary = filepath.Join(dir, "missing")
	if err := runTarget(t.Context(), f, discardLogger(), nil, dual); err != nil {
		t.Fatalf("override forced unchanged FRR: %v", err)
	}
	if bytes.Equal(old, pairBytes(t, path)) {
		t.Fatal("unchanged FRR did not advance the baseline")
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1)
	f.VtyshBinary = filepath.Join(dir, "test-vtysh")
	v6Path := breakerPath(t, f, "ipv6", "aggregate")
	old = pairBytes(t, v6Path)
	if err := runTarget(t.Context(), f, discardLogger(), nil, targetCovers{v4: dual.v4}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(old, pairBytes(t, v6Path)) || bytes.Contains(pairBytes(t, f.FRRConf), []byte(testIPIntelV6)) {
		t.Fatal("empty override must update FRR and retain the IPv6 baseline")
	}
}

func TestBreakerSignedFeed(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetGoBGPFeed)
	f.GoBGPFamily, f.GoBGPCommunity = "ipv4", "64496:201"
	f.GoBGPNextHop, f.GoBGPLocalPref = "192.0.2.1", "100"
	f.GoBGPExcludeFile = f.TargetOutput + ".cuts"
	f.KeyFile = f.TargetOutput + ".key"
	f.ManifestOut = f.TargetOutput + ".manifest"
	writeBreakerFixture(t, f.GoBGPExcludeFile, "192.0.2.128/25")
	writeBreakerFixture(t, f.KeyFile, strings.Repeat("12", 32))
	c := targetCovers{v4: feedPrefixes(t, testPrefix1), v6: feedPrefixes(t, testIPIntelV6)}
	c.policies = policyCovers{provenance.Policy201: c.v4, provenance.Policy203: c.v6}
	run := func() error { return runTarget(t.Context(), f, discardLogger(), nil, c) }
	manifest := f.ManifestOut
	f.ManifestOut = filepath.Join(t.TempDir(), "missing", "manifest")
	if err := run(); err == nil {
		t.Fatal("missing manifest parent accepted")
	}
	assertMissing(t, f.Breaker.StateDir)
	assertMissing(t, f.TargetOutput)
	f.ManifestOut = manifest
	if err := run(); err != nil {
		t.Fatal(err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", "192.0.2.0/25")
	checkBaseline(t, f, "ipv4", "201", "192.0.2.0/25")
	assertMissing(t, breakerPath(t, f, "ipv6", "aggregate"))
	assertMissing(t, breakerPath(t, f, "ipv6", "203"))
	feed, signature := pairBytes(t, f.TargetOutput), pairBytes(t, manifest)
	writeBreakerFixture(t, f.GoBGPExcludeFile, "192.0.2.0/25")
	if err := run(); !errors.Is(err, errBreakerBlocked) || strings.Count(err.Error(), "drop_ratio_exceeded") != 2 {
		t.Fatalf("replacement after exclusions: %v", err)
	}
	writeBreakerFixture(t, f.GoBGPExcludeFile, testPrefix1)
	if err := run(); !errors.Is(err, errBreakerBlocked) || strings.Count(err.Error(), "empty_next") != 2 {
		t.Fatalf("empty after exclusions: %v", err)
	}
	if !bytes.Equal(feed, pairBytes(t, f.TargetOutput)) || !bytes.Equal(signature, pairBytes(t, manifest)) {
		t.Fatal("blocked candidate changed signed pair")
	}
}

func TestBreakerRejectsSwappedStagedFeed(t *testing.T) {
	t.Parallel()
	checkBreakerStagedChange(t, 1, "swap")
}

func TestBreakerRejectsSwappedStagedManifest(t *testing.T) {
	t.Parallel()
	checkBreakerStagedChange(t, 2, "swap")
}

func TestSignedPairRejectsCorruptBytesAfterSync(t *testing.T) {
	t.Parallel()
	for i, name := range []string{"feed", "manifest"} {
		for _, change := range []string{"truncate", "overwrite"} {
			t.Run(name+"/"+change, func(t *testing.T) {
				t.Parallel()
				checkBreakerStagedChange(t, i+1, change)
			})
		}
	}
}

func checkBreakerStagedChange(t *testing.T, changeAt int, change string) {
	t.Helper()
	f := stagingFlags(t, TargetGoBGPFeed, true)
	f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
		t.Fatal(err)
	}
	path := breakerPath(t, f, "ipv4", "aggregate")
	before := map[string][]byte{path: pairBytes(t, path), f.LastSuccessFile: []byte("previous")}
	feed, signature := pairBytes(t, f.TargetOutput), pairBytes(t, f.ManifestOut)
	ops := targetOps{pair: defaultPairOps(), syncParent: fsio.SyncParent}
	ops.pair.rename = func(*os.Root, string, string) error {
		t.Error("attempted publication of a damaged pair")

		return os.ErrInvalid
	}
	var staged string
	syncs := 0
	ops.pair.syncFile = func(tmp *os.File) error {
		if err := tmp.Sync(); err != nil {
			return err
		}
		syncs++
		if syncs != changeAt {
			return nil
		}
		switch change {
		case "truncate":
			return tmp.Truncate(0)
		case "overwrite":
			_, err := tmp.WriteAt([]byte{0}, 0)

			return err
		}
		output := []string{f.TargetOutput, f.ManifestOut}[changeAt-1]
		staged = filepath.Join(filepath.Dir(output), filepath.Base(tmp.Name()))
		writeBreakerFixture(t, staged+".other", "replacement")

		return os.Rename(staged+".other", staged)
	}
	c.v4 = feedPrefixes(t, testPrefix1+" "+testPrefix2)
	err := ops.run(t.Context(), f, discardLogger(), nil, c)
	if err == nil {
		err = finishCycle(t.Context(), f, nil, nil)
	}
	if syncs < changeAt || !errors.Is(err, fsio.ErrArtifact) || errors.Is(err, errFeedRollback) {
		t.Fatalf("expected rejection after sync %d, got %d syncs: %v", changeAt, syncs, err)
	}
	if change == "swap" {
		if string(pairBytes(t, staged)) != "replacement" {
			t.Fatal("cleanup changed the foreign file")
		}
		if !bytes.Equal(feed, pairBytes(t, f.TargetOutput)) || !bytes.Equal(signature, pairBytes(t, f.ManifestOut)) {
			t.Fatal("staged replacement changed the previous signed pair")
		}
	} else {
		before[f.TargetOutput], before[f.ManifestOut] = feed, signature
	}
	assertStagingUnchanged(t, before)
}

func TestBreakerCancelAfterOutputSync(t *testing.T) {
	t.Parallel()
	for _, target := range []string{TargetFile, TargetGoBGPFeed, TargetIOSXE} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			checkCancelDuringStaging(t, target, false)
		})
	}
}

func TestBreakerCancelDuringSignedStaging(t *testing.T) {
	t.Parallel()
	checkCancelDuringStaging(t, TargetGoBGPFeed, true)
}

func TestBreakerCancelAfterFeedRename(t *testing.T) {
	t.Parallel()
	f := stagingFlags(t, TargetGoBGPFeed, true)
	f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
		t.Fatal(err)
	}
	path := breakerPath(t, f, "ipv4", "aggregate")
	before := map[string][]byte{
		f.TargetOutput:    pairBytes(t, f.TargetOutput),
		f.ManifestOut:     pairBytes(t, f.ManifestOut),
		path:              pairBytes(t, path),
		f.LastSuccessFile: []byte("previous"),
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ops := targetOps{pair: defaultPairOps(), syncParent: fsio.SyncParent}
	ops.pair.rename = func(dir *os.Root, src, dst string) error {
		if dst == filepath.Base(f.ManifestOut) {
			t.Fatal("attempted manifest publication after cancellation")
		}
		if err := dir.Rename(src, dst); err != nil {
			return err
		}
		if strings.HasPrefix(src, ".georoute-tmp-") {
			cancel()
		}

		return nil
	}
	c.v4 = feedPrefixes(t, testPrefix1+" "+testPrefix2)
	err := ops.run(ctx, f, discardLogger(), nil, c)
	if !errors.Is(err, context.Canceled) || errors.Is(err, errFeedRollback) {
		t.Fatalf("expected cancellation with successful feed rollback: %v", err)
	}
	assertStagingUnchanged(t, before)
}

func stagingFlags(t *testing.T, target string, signed bool) Flags {
	t.Helper()
	f := breakerFlags(t, target)
	f.TargetOutput = filepath.Join(t.TempDir(), "out")
	if target == TargetGoBGPFeed {
		f.GoBGPFamily, f.GoBGPCommunity = "ipv4", "64496:201"
		f.GoBGPNextHop, f.GoBGPLocalPref = "192.0.2.1", "100"
		f.GoBGPExcludeFile = filepath.Join(t.TempDir(), "exclude")
		writeBreakerFixture(t, f.GoBGPExcludeFile, "192.0.2.128/25")
	}
	if signed {
		pair := signedPairFlags(t)
		f.TargetOutput, f.ManifestOut, f.KeyFile = pair.TargetOutput, pair.ManifestOut, pair.KeyFile
	}

	return f
}

func checkCancelDuringStaging(t *testing.T, target string, signed bool) {
	t.Helper()
	f := stagingFlags(t, target, signed)
	wantSyncs := 1
	if signed {
		wantSyncs = 2
	}
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
		t.Fatal(err)
	}
	path := breakerPath(t, f, "ipv4", "aggregate")
	before := map[string][]byte{
		f.TargetOutput: pairBytes(t, f.TargetOutput),
		path:           pairBytes(t, path),
	}
	if signed {
		before[f.ManifestOut] = pairBytes(t, f.ManifestOut)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ops := targetOps{pair: defaultPairOps(), syncParent: fsio.SyncParent}
	syncs := 0
	ops.pair.syncFile = func(tmp *os.File) error {
		if err := tmp.Sync(); err != nil {
			return err
		}
		syncs++
		if syncs == wantSyncs {
			cancel()
		}

		return nil
	}
	c.v4 = feedPrefixes(t, testPrefix1+" "+testPrefix2)
	err := ops.run(ctx, f, discardLogger(), nil, c)
	if !errors.Is(err, context.Canceled) || syncs != wantSyncs {
		t.Fatalf("expected cancellation after %d syncs: syncs=%d err=%v", wantSyncs, syncs, err)
	}
	assertStagingUnchanged(t, before)
}

func assertStagingUnchanged(t *testing.T, before map[string][]byte) {
	t.Helper()
	for name, want := range before {
		if !bytes.Equal(want, pairBytes(t, name)) {
			t.Errorf("failed staging changed %s", name)
		}
		entries, readErr := os.ReadDir(filepath.Dir(name))
		if readErr != nil || len(entries) != 1 {
			t.Errorf("staging residue near %s: %v, err=%v", name, entries, readErr)
		}
	}
}

func TestBreakerIOSXEAfterBlocklist(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetIOSXE)
	f.Source = SourceIPIntel
	snap := sourceSnapshot{
		v4:       feedPrefixes(t, testPrefix1),
		v6:       feedPrefixes(t, testIPIntelV6),
		blocksV4: feedPrefixes(t, "192.0.2.128/25"),
	}
	run := func() error { return runSingleSource(t.Context(), f, discardLogger(), nil, snap) }
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(pairBytes(t, f.TargetOutput), []byte("permit 192.0.2.0/25")) {
		t.Fatal("IOS XE did not render the managed cover")
	}
	checkBaseline(t, f, "ipv4", "aggregate", "192.0.2.0/25")
	assertMissing(t, breakerPath(t, f, "ipv6", "aggregate"))
	snap.blocksV4 = feedPrefixes(t, "192.0.2.0/25")
	f.TargetMode = TargetModeApply
	if err := run(); !errors.Is(err, errBreakerBlocked) {
		t.Fatalf("expected block before SSH: %v", err)
	}
	f.Breaker.Override = true
	if err := run(); !errors.Is(err, iosxe.ErrApplyConfig) {
		t.Fatalf("expected apply failure: %v", err)
	}
	f.IOSXESSHHost, f.IOSXESSHUser = "192.0.2.1", "operator"
	f.IOSXESSHKeyFile = f.TargetOutput + ".missing"
	f.IOSXEKnownHostsFile = f.TargetOutput + ".known"
	if err := run(); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "read ssh key") {
		t.Fatalf("SSH preflight failure: %v", err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", "192.0.2.0/25")
}

func breakerIOSXEApplyFlags(t *testing.T) Flags {
	t.Helper()
	f := breakerFlags(t, TargetIOSXE)
	f.TargetMode = TargetModeApply
	f.IOSXEAllowUnsafeNoRevert, f.IOSXERevertTimerMinutes = true, 0
	f.IOSXESSHHost, f.IOSXESSHUser = "203.0.113.1", "operator"
	f.IOSXESSHKeyFile, f.IOSXEKnownHostsFile = f.TargetOutput+".key", f.TargetOutput+".known"

	return f
}

func TestBreakerIOSXEConflictDuringPreflight(t *testing.T) {
	t.Parallel()
	f := breakerIOSXEApplyFlags(t)
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	ops := targetOps{syncParent: fsio.SyncParent}
	calls := 0
	ops.exchange = func(_ context.Context, script string) (string, string, error) {
		calls++
		if calls != 1 || !strings.Contains(script, "show running-config") || strings.Contains(script, "configure terminal") {
			t.Fatalf("unexpected SSH script: %s", script)
		}
		putBaseline(t, f, testPrefix2, time.Unix(1, 0))

		return "edge#show running-config\r\n\r\nend\r\nedge#exit\r\n", "", nil
	}
	if err := ops.run(t.Context(), f, discardLogger(), nil, c); calls != 1 || !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("expected conflict after preflight: calls=%d err=%v", calls, err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix2)
}

func TestBreakerIOSXEApplyPostcheck(t *testing.T) {
	t.Parallel()
	f := breakerIOSXEApplyFlags(t)
	path := breakerPath(t, f, "ipv4", "aggregate")
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	installed, renderErr := iosxe.Render(f.IOSXEConfig(), c.v4)
	if renderErr != nil {
		t.Fatal(renderErr)
	}
	var before []byte
	calls := 0
	ops := targetOps{syncParent: fsio.SyncParent}
	ops.exchange = func(_ context.Context, script string) (string, string, error) {
		calls++
		if before == nil {
			assertMissing(t, path)
		} else if !bytes.Equal(before, pairBytes(t, path)) {
			t.Fatal("baseline advanced before postcheck")
		}
		if calls == 2 || calls == 5 {
			if !strings.Contains(script, "configure terminal") ||
				!strings.Contains(script, "permit "+testPrefix1) ||
				strings.Contains(script, "permit "+testPrefix2) != (calls == 5) {
				t.Fatalf("unexpected apply script: %s", script)
			}

			return script, "", nil
		}
		if !strings.Contains(script, "show running-config") {
			t.Fatalf("unexpected SSH command: %s", script)
		}
		state := installed
		if calls == 1 {
			state = ""
		}

		return "edge#show running-config\r\n" + state + "\r\nend\r\nedge#exit\r\n", "", nil
	}
	if err := ops.run(t.Context(), f, discardLogger(), nil, c); err != nil || calls != 3 {
		t.Fatalf("initial postcheck: calls=%d err=%v", calls, err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1)
	before = pairBytes(t, path)
	// The router still reports the first configuration after the second apply.
	c.v4 = feedPrefixes(t, testPrefix1+" "+testPrefix2)
	err := ops.run(t.Context(), f, discardLogger(), nil, c)
	if !errors.Is(err, iosxe.ErrPostcheckFailed) || calls != 6 || !bytes.Equal(before, pairBytes(t, path)) {
		t.Fatalf("failed postcheck must preserve the baseline: calls=%d err=%v", calls, err)
	}
	assertMissing(t, f.TargetOutput)
}

func TestBreakerIPIntelFilteredEmpty(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ source, policy string }{
		{testSourceBGP, "202"},
		{"ip2location_proxy", "block"},
	} {
		t.Run(tc.policy, func(t *testing.T) {
			t.Parallel()
			checkEmptyIPIntelSnapshot(t, tc.source, tc.policy)
		})
	}
}

func checkEmptyIPIntelSnapshot(t *testing.T, source, nextPolicy string) {
	t.Helper()
	flags := func(src, policy string) Flags {
		return ipintelTestFlags(t, []ipintelPrefixItem{
			{Prefix: testPrefix1, Country: "UZ", Source: src, Policy: policy, ASN: 64496},
		}, `{"asn":64496,"org":"Example ISP"}`)
	}
	f := flags(testSourceBGP, "201")
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	f.Multi.GoBGPPolicyFilter = "201"
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	next := flags(source, nextPolicy)
	next.Breaker, next.TargetOutput, next.Multi.GoBGPPolicyFilter = f.Breaker, f.TargetOutput, "201"
	next.ExtrasV4File = next.TargetOutput + ".extras"
	writeBreakerFixture(t, next.ExtrasV4File, testPrefix2+"\n")
	writeBreakerFixture(t, next.TargetOutput, "unchanged")
	reg := prometheus.NewRegistry()
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	err := Run(t.Context(), next, "test", logger, telemetry.NewMetrics(reg, next.Country))
	if !errors.Is(err, cover.ErrEmptyCover) || !errors.Is(err, errBreakerBlocked) {
		t.Fatalf("filtered snapshot: %v", err)
	}
	for _, policy := range []string{"aggregate", "201"} {
		path := breakerPath(t, f, "ipv4", policy)
		if !strings.Contains(log.String(), "policy="+policy+" state_file="+path+" reason=empty_next") {
			t.Errorf("missing empty_next for %s: %s", policy, log.String())
		}
		checkBaseline(t, f, "ipv4", policy, testPrefix1)
	}
	assertBreakerTrips(t, reg,
		`{country="uz",family="ipv4",policy="aggregate",reason="empty_next",target="file"} 1`,
		`{country="uz",family="ipv4",policy="201",reason="empty_next",target="file"} 1`)
	next.Breaker.Override = true
	if err = Run(t.Context(), next, "test", discardLogger(), nil); !errors.Is(err, cover.ErrEmptyCover) {
		t.Fatalf("override accepted an empty filtered snapshot: %v", err)
	}
	if string(pairBytes(t, f.TargetOutput)) != "unchanged" {
		t.Fatal("published an empty filtered snapshot")
	}
}

func TestBreakerPolicyMigration(t *testing.T) {
	t.Parallel()
	for _, sources := range []string{"", "ipintel"} {
		t.Run("sources="+sources, func(t *testing.T) {
			t.Parallel()
			f := breakerFlags(t, TargetFile)
			f.Country = "UZ"
			run := func(policy string) error {
				flags := ipintelTestFlags(t, []ipintelPrefixItem{
					{Prefix: testPrefix1, Country: "UZ", Source: testSourceBGP, Policy: policy, ASN: 64496},
				}, `{"asn":64496,"org":"Example ISP"}`)
				flags.Multi.Sources = sources
				flags.Breaker, flags.TargetOutput = f.Breaker, f.TargetOutput

				return Run(t.Context(), flags, "test", discardLogger(), nil)
			}
			if err := run("201"); err != nil {
				t.Fatal(err)
			}
			f.Breaker.ColdStart = "fail"
			writeBreakerFixture(t, f.TargetOutput, "unchanged")
			err := run("202")
			if !errors.Is(err, errBreakerBlocked) || !strings.Contains(err.Error(), "empty_next") ||
				!strings.Contains(err.Error(), "cold_start") || strings.Contains(err.Error(), "drop_ratio_exceeded") {
				t.Fatalf("policy migration: %v", err)
			}
			checkBaseline(t, f, "ipv4", "aggregate", testPrefix1)
			checkBaseline(t, f, "ipv4", "201", testPrefix1)
			assertMissing(t, breakerPath(t, f, "ipv4", "202"))
			if string(pairBytes(t, f.TargetOutput)) != "unchanged" {
				t.Fatal("migration changed target")
			}
		})
	}
}

func TestBreakerIntegrityFailures(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"corrupt", "wrong-key", "symlink", "directory", "oversized", "permissions"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f := breakerFlags(t, TargetFile)
			f.Breaker.Override = true
			if err := os.Mkdir(f.Breaker.StateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := breakerPath(t, f, "ipv4", "aggregate")
			switch kind {
			case "corrupt":
				writeBreakerFixture(t, path, "{")
			case "wrong-key":
				other := f
				other.Country = "UZ"
				if err := os.Rename(putBaseline(t, other, testPrefix1, time.Now()), path); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("missing", path); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				writeBreakerFixture(t, path, "")
				if err := os.Truncate(path, cover.MaxBreakerBaselineBytes+1); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := os.Chmod(putBaseline(t, f, testPrefix1, time.Now()), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			err := runTarget(t.Context(), f, discardLogger(), nil, targetCovers{v4: feedPrefixes(t, testPrefix1)})
			if !errors.Is(err, errBreakerBlocked) || !strings.Contains(err.Error(), "corrupt_baseline") {
				t.Fatalf("override accepted %s: %v", kind, err)
			}
			assertMissing(t, f.TargetOutput)
		})
	}
}

func TestBreakerRejectsWrongFamilyBeforeBaseline(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	f.Breaker.Override = true
	path := putBaseline(t, f, testPrefix1, time.Now())
	writeBreakerFixture(t, path, "bad")
	c := targetCovers{v4: feedPrefixes(t, testIPIntelV6)}
	err := runTarget(t.Context(), f, discardLogger(), nil, c)
	if !errors.Is(err, cover.ErrBreakerFamilyMismatch) || !strings.Contains(err.Error(), "family_mismatch") {
		t.Fatalf("wrong family: %v", err)
	}
	assertMissing(t, f.TargetOutput)
	if string(pairBytes(t, path)) != "bad" {
		t.Fatal("wrong family advanced baseline")
	}
}

func TestBreakerAgeAndChurn(t *testing.T) {
	t.Parallel()
	for _, offset := range []time.Duration{-time.Hour, time.Hour} {
		t.Run(offset.String(), func(t *testing.T) {
			t.Parallel()
			f := breakerFlags(t, TargetFile)
			f.Breaker.MaxBaselineAge = time.Minute
			putBaseline(t, f, testPrefix1, time.Now().Add(offset))
			c := targetCovers{v4: feedPrefixes(t, testPrefix1+" "+testPrefix2)}
			run := func() error { return runTarget(t.Context(), f, discardLogger(), nil, c) }
			if err := run(); !errors.Is(err, errBreakerBlocked) || !strings.Contains(err.Error(), "stale_baseline") {
				t.Fatalf("age: %v", err)
			}
			assertMissing(t, f.TargetOutput)
			f.Breaker.MaxBaselineAge = 0
			f.Breaker.MaxChurnRatio = big.NewRat(1, 2)
			if err := run(); !errors.Is(err, errBreakerBlocked) || !strings.Contains(err.Error(), "churn_ratio_exceeded") {
				t.Fatalf("churn: %v", err)
			}
			assertMissing(t, f.TargetOutput)
			f.Breaker.MaxChurnRatio = big.NewRat(1, 1)
			if err := run(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBreakerCommitFailureAndRestart(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
	old := pairBytes(t, path)
	c := targetCovers{v4: feedPrefixes(t, testPrefix1+" "+testPrefix2)}
	bad := f
	bad.TargetOutput = filepath.Join(t.TempDir(), "missing", "file")
	if err := runTarget(t.Context(), bad, discardLogger(), nil, c); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected target failure: %v", err)
	}
	assertMissing(t, bad.TargetOutput)
	if !bytes.Equal(old, pairBytes(t, path)) {
		t.Fatal("failed commit advanced baseline")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := runTarget(ctx, f, discardLogger(), nil, c); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel before commit: %v", err)
	}
	if err := WriteTargetOutput(ctx, f.TargetOutput, cover.RenderLines(c.v4), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel before staging: %v", err)
	}
	assertMissing(t, f.TargetOutput)
	updates, err := evaluateCovers(t.Context(), &f, discardLogger(), nil, c)
	defer updates.close()
	if err != nil {
		t.Fatal(err)
	}
	if err = WriteTargetOutput(t.Context(), f.TargetOutput, cover.RenderLines(c.v4), nil); err != nil {
		t.Fatal(err)
	}
	if err = persistBaselines(ctx, updates, fsio.SyncParent); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel after commit: %v", err)
	}
	if !bytes.Equal(old, pairBytes(t, path)) {
		t.Fatal("interrupted write advanced baseline")
	}
	if err = runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
		t.Fatal(err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1+"\n"+testPrefix2)
}

func TestBreakerSyncParentFailure(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
	want := testPrefix1 + "\n" + testPrefix2
	syncErr := errors.New("sync parent failed")
	ops := targetOps{syncParent: func(root *os.Root) error {
		if filepath.Clean(root.Name()) != filepath.Dir(path) {
			t.Fatalf("unexpected state directory: %s", root.Name())
		}
		checkBaseline(t, f, "ipv4", "aggregate", want)

		return syncErr
	}}
	c := targetCovers{v4: feedPrefixes(t, testPrefix1+" "+testPrefix2)}
	err := ops.run(t.Context(), f, discardLogger(), nil, c)
	if !errors.Is(err, syncErr) || !strings.Contains(err.Error(), "target committed, write baseline "+path) {
		t.Fatalf("lost post-rename error: %v", err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", want)
	if string(pairBytes(t, f.TargetOutput)) != want+"\n" {
		t.Fatal("sync failure rolled back the target")
	}
}

func TestBreakerSeedRejectsCompetingDirectory(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	path := breakerPath(t, f, "ipv4", "aggregate")
	const corrupt = "corrupt baseline"
	failFirstSeed(t, &f, os.ErrExist, func() error {
		if err := os.Mkdir(f.Breaker.StateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		writeBreakerFixture(t, path, corrupt)

		return nil
	})
	if err := f.CheckArtifactPaths(); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("accepted competing state directory on retry: %v", err)
	}
	if string(pairBytes(t, path)) != corrupt {
		t.Fatal("overwrote the competing baseline")
	}
}

func TestBreakerSeedRejectsCompetingBaseline(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
	path := breakerPath(t, f, "ipv4", "201")
	const corrupt = "competing baseline"
	syncs := 0
	ops := targetOps{syncParent: func(root *os.Root) error {
		syncs++
		if syncs == 1 {
			checkBaseline(t, f, "ipv4", "aggregate", testPrefix1)
			assertMissing(t, path)
			writeBreakerFixture(t, path, corrupt)
		}

		return fsio.SyncParent(root)
	}}
	v4 := feedPrefixes(t, testPrefix1)
	c := targetCovers{v4: v4, policies: policyCovers{provenance.Policy201: v4}}
	err := ops.run(t.Context(), f, discardLogger(), nil, c)
	if syncs != 1 || !errors.Is(err, os.ErrExist) || !strings.Contains(err.Error(), path) {
		t.Fatalf("expected a conflict on the second baseline: syncs=%d err=%v", syncs, err)
	}
	if entries, readErr := os.ReadDir(f.Breaker.StateDir); readErr != nil || len(entries) != 2 {
		t.Fatalf("expected only the two baselines: %v, %v", entries, readErr)
	}
	if string(pairBytes(t, path)) != corrupt || string(pairBytes(t, f.TargetOutput)) != testPrefix1+"\n" {
		t.Fatal("overwrote the competing baseline or rolled back the target")
	}
	if err = finishCycle(t.Context(), f, nil, nil); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("accepted an incomplete seed for last-success: %v", err)
	}
	assertStagingUnchanged(t, map[string][]byte{f.LastSuccessFile: []byte("previous")})
}

func TestBreakerRejectsDamagedBaselineAfterSyncParent(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"seed", "update"} {
		for _, change := range []string{"truncate", "overwrite", "mode"} {
			t.Run(stage+"/"+change, func(t *testing.T) {
				t.Parallel()
				f := breakerFlags(t, TargetFile)
				f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
				writeBreakerFixture(t, f.LastSuccessFile, "previous")
				if stage == "update" {
					putBaseline(t, f, testPrefix1, time.Unix(1, 0))
				}
				if err := f.CheckArtifactPaths(); err != nil {
					t.Fatal(err)
				}
				path := breakerPath(t, f, "ipv4", "aggregate")
				want := testPrefix1 + "\n" + testPrefix2
				changed := false
				ops := targetOps{syncParent: func(root *os.Root) error {
					if err := fsio.SyncParent(root); err != nil || changed {
						return err
					}
					checkBaseline(t, f, "ipv4", "aggregate", want)
					changed = true

					return changePublishedFile(t, path, change)
				}}
				c := targetCovers{v4: feedPrefixes(t, testPrefix1+" "+testPrefix2)}
				err := ops.run(t.Context(), f, discardLogger(), nil, c)
				if err == nil {
					err = finishCycle(t.Context(), f, nil, nil)
				}
				if !changed || !errors.Is(err, fsio.ErrArtifact) || !strings.Contains(err.Error(), "write baseline "+path) {
					t.Fatalf("expected baseline rejection after parent sync: %v", err)
				}
				if string(pairBytes(t, f.TargetOutput)) != want+"\n" {
					t.Fatal("baseline failure rolled back the committed target")
				}
				assertStagingUnchanged(t, map[string][]byte{f.LastSuccessFile: []byte("previous")})
			})
		}
	}
}

func TestBreakerRechecksPublishedBaseline(t *testing.T) {
	t.Parallel()
	for _, phase := range []struct {
		name   string
		syncAt int
	}{
		{"policy-201", 2},
		{"seed-parent", 3},
	} {
		for _, change := range []string{"truncate", "overwrite"} {
			t.Run(phase.name+"/"+change, func(t *testing.T) {
				t.Parallel()
				f := breakerFlags(t, TargetFile)
				f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
				writeBreakerFixture(t, f.LastSuccessFile, "previous")
				if err := f.CheckArtifactPaths(); err != nil {
					t.Fatal(err)
				}
				path := breakerPath(t, f, "ipv4", "aggregate")
				syncs := 0
				ops := targetOps{syncParent: func(root *os.Root) error {
					if err := fsio.SyncParent(root); err != nil {
						return err
					}
					syncs++
					if syncs != phase.syncAt {
						return nil
					}
					checkBaseline(t, f, "ipv4", "aggregate", testPrefix1)
					checkBaseline(t, f, "ipv4", "201", testPrefix1)

					return changePublishedFile(t, path, change)
				}}
				v4 := feedPrefixes(t, testPrefix1)
				c := targetCovers{v4: v4, policies: policyCovers{provenance.Policy201: v4}}
				err := ops.run(t.Context(), f, discardLogger(), nil, c)
				if syncs != phase.syncAt || !errors.Is(err, fsio.ErrArtifact) ||
					!strings.Contains(err.Error(), filepath.Base(path)) {
					t.Fatalf("expected aggregate rejection at sync %d: syncs=%d err=%v", phase.syncAt, syncs, err)
				}
				assertSeedUncommitted(t, f)
			})
		}
	}
}

func TestBreakerFileSwapPreservesLastSuccess(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"target-sync", "baseline-sync"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			checkBreakerFileSwap(t, stage)
		})
	}
}

func checkBreakerFileSwap(t *testing.T, stage string) {
	t.Helper()
	f := breakerFlags(t, TargetFile)
	f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
	ops := targetOps{pair: defaultPairOps(), syncParent: fsio.SyncParent}
	var path string
	if stage == "target-sync" {
		writeBreakerFixture(t, f.TargetOutput, "previous target")
		ops.pair.syncFile = func(tmp *os.File) error {
			if err := tmp.Sync(); err != nil {
				return err
			}
			path = filepath.Join(filepath.Dir(f.TargetOutput), filepath.Base(tmp.Name()))

			return changePublishedFile(t, path, "swap")
		}
	} else {
		path = breakerPath(t, f, "ipv4", "aggregate")
		ops.syncParent = func(root *os.Root) error {
			if err := fsio.SyncParent(root); err != nil {
				return err
			}

			return changePublishedFile(t, path, "swap")
		}
	}
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	if err := ops.run(t.Context(), f, discardLogger(), nil, c); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("accepted file swap during %s: %v", stage, err)
	}
	if string(pairBytes(t, path)) != "replacement" {
		t.Fatalf("file swap did not reach %s", path)
	}
	if stage == "target-sync" {
		if string(pairBytes(t, f.TargetOutput)) != "previous target" {
			t.Fatal("swapped temporary file replaced the previous target")
		}
		assertMissing(t, f.Breaker.StateDir)
	}
	if err := finishCycle(t.Context(), f, nil, nil); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("accepted incomplete seed for last-success: %v", err)
	}
	assertStagingUnchanged(t, map[string][]byte{f.LastSuccessFile: []byte("previous")})
}

func TestBreakerSeedParentSyncFailure(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"nested", "state"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkSeedParentSyncFailure(t, name)
		})
	}
}

func checkSeedParentSyncFailure(t *testing.T, failAt string) {
	t.Helper()
	f := breakerFlags(t, TargetFile)
	f.Breaker.StateDir = filepath.Join(t.TempDir(), "nested", "state")
	f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	batch, err := evaluateCovers(t.Context(), &f, discardLogger(), nil, c)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.close()
	if err = WriteTargetOutput(t.Context(), f.TargetOutput, cover.RenderLines(c.v4), nil); err != nil {
		t.Fatal(err)
	}
	syncErr := errors.New("seed parent sync failed")
	var published os.FileInfo
	batch.dir.SyncParent = func(parent *os.Root) error {
		info, statErr := parent.Lstat(failAt)
		if errors.Is(statErr, os.ErrNotExist) {
			return fsio.SyncParent(parent)
		}
		if statErr != nil || !info.IsDir() {
			t.Fatalf("expected published directory %s: %v, %v", failAt, info, statErr)
		}
		if published != nil && !os.SameFile(published, info) {
			t.Fatalf("retry replaced %s", failAt)
		}
		published = info

		return syncErr
	}
	if err = persistBaselines(t.Context(), batch, fsio.SyncParent); !errors.Is(err, syncErr) {
		t.Fatalf("lost seed parent sync failure: %v", err)
	}
	if string(pairBytes(t, f.TargetOutput)) != testPrefix1+"\n" {
		t.Fatal("seed sync failure changed the committed target")
	}
	pinned := f.Breaker.checkedDir.Load()
	if failAt == "state" {
		if pinned.pendingSeed == nil || !os.SameFile(pinned.pendingSeed, published) {
			t.Fatal("lost pending seed identity")
		}
		assertMissing(t, breakerPath(t, f, "ipv4", "aggregate"))
	} else {
		if pinned.pendingSeed != nil {
			t.Fatal("pinned an intermediate directory as the final seed")
		}
		assertMissing(t, f.Breaker.StateDir)
	}
	assertSeedUncommitted(t, f)
	checkSeedParentRetry(t, f, c, targetOps{syncParent: batch.dir.SyncParent}, syncErr)
}

func assertSeedUncommitted(t *testing.T, f Flags) {
	t.Helper()
	pinned := f.Breaker.checkedDir.Load()
	if pinned.seedRoot == nil || pinned.info != nil {
		t.Fatal("finalized an unsynced seed")
	}
	if err := finishCycle(t.Context(), f, nil, nil); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("accepted an unsynced seed for last-success: %v", err)
	}
	assertStagingUnchanged(t, map[string][]byte{f.LastSuccessFile: []byte("previous")})
}

func checkSeedParentRetry(t *testing.T, f Flags, c targetCovers, ops targetOps, syncErr error) {
	t.Helper()
	original := f.Breaker.checkedDir.Load()
	if err := ops.run(t.Context(), f, discardLogger(), nil, c); !errors.Is(err, syncErr) {
		t.Fatalf("retry skipped the failed parent sync: %v", err)
	}
	assertSeedUncommitted(t, f)
	pending := f.Breaker.checkedDir.Load()
	if pending.seedRoot != original.seedRoot || pending.pendingSeed == nil {
		t.Fatal("retry lost the original ancestor or pending seed")
	}
	if original.pendingSeed != nil && !os.SameFile(original.pendingSeed, pending.pendingSeed) {
		t.Fatal("retry changed the pending seed identity")
	}

	want := []string{original.seedRoot.ancestorPath(), filepath.Dir(original.canonical)}
	synced := make([]string, 0, len(want))
	ops.syncParent = func(parent *os.Root) error {
		if path := filepath.Clean(parent.Name()); path != original.canonical {
			synced = append(synced, path)
		}

		return fsio.SyncParent(parent)
	}
	if err := ops.run(t.Context(), f, discardLogger(), nil, c); err != nil {
		t.Fatalf("retry after parent sync recovery: %v", err)
	}
	if !slices.Equal(synced, want) {
		t.Fatalf("synced seed parents %v, want %v", synced, want)
	}
	final := f.Breaker.checkedDir.Load()
	if final.seedRoot != nil || final.pendingSeed != nil || !os.SameFile(final.info, pending.pendingSeed) {
		t.Fatal("successful retry did not finalize the pending seed")
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1)
	if err := finishCycle(t.Context(), f, nil, nil); err != nil {
		t.Fatal(err)
	}
	if string(pairBytes(t, f.LastSuccessFile)) == "previous" {
		t.Fatal("successful retry did not advance last-success")
	}
}

func TestBreakerRetriesFailedSeedPreparation(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	transient := errors.New("temporary seed verification failure")
	failFirstSeed(t, &f, transient, func() error { return transient })
	assertMissing(t, f.Breaker.StateDir)

	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
		t.Fatalf("retry with the original flags: %v", err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1)
	if err := finishCycle(t.Context(), f, nil, nil); err != nil {
		t.Fatal(err)
	}
	if string(pairBytes(t, f.LastSuccessFile)) == "previous" {
		t.Fatal("successful retry did not advance last-success")
	}
}

func failFirstSeed(t *testing.T, f *Flags, want error, beforePublish func() error) {
	t.Helper()
	f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	batch, err := evaluateCovers(t.Context(), f, discardLogger(), nil, c)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.close()
	if err = WriteTargetOutput(t.Context(), f.TargetOutput, cover.RenderLines(c.v4), nil); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(f.Breaker.StateDir)
	var staged string
	batch.dir.BeforePublish = func() error {
		assertMissing(t, f.Breaker.StateDir)
		entries, readErr := os.ReadDir(parent)
		if readErr != nil {
			t.Fatal(readErr)
		}
		for _, entry := range entries {
			if entry.IsDir() && strings.HasPrefix(entry.Name(), ".georoute-state-seed-") {
				staged = filepath.Join(parent, entry.Name())
			}
		}

		return beforePublish()
	}
	if err = persistBaselines(t.Context(), batch, fsio.SyncParent); !errors.Is(err, want) {
		t.Fatalf("seed preparation: %v, want %v", err, want)
	}
	if staged == "" || f.Breaker.checkedDir.Load() != batch.pinned {
		t.Fatal("expected an unpublished temporary directory and the original pin")
	}
	assertMissing(t, staged)
	if err = finishCycle(t.Context(), *f, nil, nil); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("accepted failed seed for last-success: %v", err)
	}
	if string(pairBytes(t, f.LastSuccessFile)) != "previous" {
		t.Fatal("failed seed advanced last-success")
	}
}

func TestBreakerFailedSecondBaselineKeepsSeedRoot(t *testing.T) {
	t.Parallel()
	f := failedSecondBaseline(t)
	v4 := feedPrefixes(t, testPrefix1+" "+testPrefix2)
	c := targetCovers{v4: v4, policies: policyCovers{provenance.Policy201: v4}}
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
		t.Fatalf("retry after second baseline sync: %v", err)
	}
	pinned := f.Breaker.checkedDir.Load()
	if pinned.seedRoot != nil || pinned.pendingSeed != nil || pinned.info == nil {
		t.Fatal("successful retry did not finalize the state directory")
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1+"\n"+testPrefix2)
	checkBaseline(t, f, "ipv4", "201", testPrefix1+"\n"+testPrefix2)
	if err := finishCycle(t.Context(), f, nil, nil); err != nil {
		t.Fatalf("finish retry: %v", err)
	}
}

func TestBreakerFailedSeedRejectsDirectorySwap(t *testing.T) {
	t.Parallel()
	f := failedSecondBaseline(t)
	replaceBreakerDir(t, f.Breaker.StateDir)
	c := targetCovers{v4: feedPrefixes(t, testPrefix2)}
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("retry accepted a replacement directory: %v", err)
	}
	if string(pairBytes(t, f.TargetOutput)) != testPrefix1+"\n" {
		t.Fatal("retry published after directory replacement")
	}
	assertMissing(t, breakerPath(t, f, "ipv4", "aggregate"))
	assertMissing(t, f.LastSuccessFile)
}

func failedSecondBaseline(t *testing.T) Flags {
	t.Helper()
	f := breakerFlags(t, TargetFile)
	f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
	v4 := feedPrefixes(t, testPrefix1)
	c := targetCovers{v4: v4, policies: policyCovers{provenance.Policy201: v4}}
	syncErr := errors.New("second parent sync failed")
	syncs := 0
	ops := targetOps{syncParent: func(root *os.Root) error {
		syncs++
		if syncs == 2 {
			return syncErr
		}

		return fsio.SyncParent(root)
	}}
	if err := ops.run(t.Context(), f, discardLogger(), nil, c); !errors.Is(err, syncErr) {
		t.Fatalf("second baseline sync: %v", err)
	}
	pinned := f.Breaker.checkedDir.Load()
	if pinned.info != nil || pinned.seedRoot != pinned.artifactPath || pinned.pendingSeed == nil {
		t.Fatal("partial seed did not retain both directory identities")
	}
	if err := finishCycle(t.Context(), f, nil, nil); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("accepted an incomplete seed for last-success: %v", err)
	}
	assertMissing(t, f.LastSuccessFile)
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1)
	checkBaseline(t, f, "ipv4", "201", testPrefix1)

	return f
}

func TestBreakerSwapDuringFinalSync(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"directory", "redirect", "dangling"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			checkSwapDuringFinalSync(t, change)
		})
	}
}

func checkSwapDuringFinalSync(t *testing.T, change string) {
	t.Helper()
	f := breakerFlags(t, TargetFile)
	link := filepath.Join(t.TempDir(), "link")
	if change != "directory" {
		if err := os.Symlink(t.TempDir(), link); err != nil {
			t.Fatal(err)
		}
		f.Breaker.StateDir = filepath.Join(link, "state")
	}
	path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
	want := testPrefix1 + "\n" + testPrefix2
	wantErr := fsio.ErrArtifact
	if change == "dangling" {
		wantErr = os.ErrNotExist
	}
	ops := targetOps{pair: defaultPairOps(), syncParent: func(root *os.Root) error {
		checkBaseline(t, f, "ipv4", "aggregate", want)
		if change == "directory" {
			replaceBreakerDir(t, f.Breaker.StateDir)
		} else {
			dest := t.TempDir()
			if change == "dangling" {
				dest = filepath.Join(dest, "missing")
			}
			if err := os.Rename(link, link+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(dest, link); err != nil {
				t.Fatal(err)
			}
		}

		return fsio.SyncParent(root)
	}}
	c := targetCovers{v4: feedPrefixes(t, testPrefix1+" "+testPrefix2)}
	err := ops.run(t.Context(), f, discardLogger(), nil, c)
	if !errors.Is(err, wantErr) || !strings.Contains(err.Error(), "target committed, write baseline "+path) {
		t.Fatalf("accepted directory swap during final sync: %v", err)
	}
	assertMissing(t, filepath.Join(f.Breaker.StateDir, filepath.Base(path)))
	if string(pairBytes(t, f.TargetOutput)) != want+"\n" {
		t.Fatal("directory replacement rolled back the committed target")
	}
}

func TestBreakerSwapBeforeLastSuccess(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	assertFailedCycle := func() {
		t.Helper()
		if err := finishCycle(t.Context(), f, nil, nil); !errors.Is(err, fsio.ErrArtifact) {
			t.Fatalf("accepted missing or replaced state directory: %v", err)
		}
		if string(pairBytes(t, f.LastSuccessFile)) != "previous" {
			t.Fatal("advanced last-success without the persisted state directory")
		}
	}
	assertFailedCycle()
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
	assertFailedCycle()
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
		t.Fatal(err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1)
	replaceBreakerDir(t, f.Breaker.StateDir)
	assertFailedCycle()
	assertMissing(t, breakerPath(t, f, "ipv4", "aggregate"))
	hs := startReadinessServer(t, f)
	hs.SetCycleFailed(false)
	assertReadyStatus(t, hs, http.StatusOK)
	err := finishCycle(t.Context(), f, hs, func(*os.File) error {
		return errors.New("staged last-success after directory replacement")
	})
	if !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("accepted replaced state directory: %v", err)
	}
	assertStagingUnchanged(t, map[string][]byte{f.LastSuccessFile: []byte("previous")})
	assertMarkerRecovery(t, f, hs)
}

func TestBreakerSwapDuringLastSuccessSync(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"without-http", "with-http"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			checkSwapDuringLastSuccessSync(t, mode)
		})
	}
}

func checkSwapDuringLastSuccessSync(t *testing.T, mode string) {
	t.Helper()
	f := breakerFlags(t, TargetFile)
	f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
		t.Fatal(err)
	}
	var hs *telemetry.Server
	if mode == "with-http" {
		hs = startReadinessServer(t, f)
		hs.SetCycleFailed(false)
		assertReadyStatus(t, hs, http.StatusOK)
	}
	swapped := false
	err := finishCycle(t.Context(), f, hs, func(tmp *os.File) error {
		if syncErr := tmp.Sync(); syncErr != nil {
			return syncErr
		}
		replaceBreakerDir(t, f.Breaker.StateDir)
		swapped = true

		return nil
	})
	if !swapped || !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("state swap during last-success sync: swapped=%t err=%v", swapped, err)
	}
	assertStagingUnchanged(t, map[string][]byte{f.LastSuccessFile: []byte("previous")})
	if hs != nil {
		assertMarkerRecovery(t, f, hs)
	}
}

func assertMarkerRecovery(t *testing.T, f Flags, hs *telemetry.Server) {
	t.Helper()
	assertReadyStatus(t, hs, http.StatusServiceUnavailable)
	dir := f.Breaker.StateDir
	if err := os.Rename(dir, dir+".replacement"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir+".old", dir); err != nil {
		t.Fatal(err)
	}
	assertReadyStatus(t, hs, http.StatusServiceUnavailable)
	if err := finishCycle(t.Context(), f, hs, nil); err != nil {
		t.Fatalf("record success after restoring directory: %v", err)
	}
	if string(pairBytes(t, f.LastSuccessFile)) == "previous" {
		t.Fatal("recovery did not update last-success")
	}
	assertReadyStatus(t, hs, http.StatusOK)
}

func TestBreakerSeedPinsDirectoryAcrossCycles(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	run := func() error { return runTarget(t.Context(), f, discardLogger(), nil, c) }
	for range 2 {
		if err := run(); err != nil {
			t.Fatal(err)
		}
	}
	replaceBreakerDir(t, f.Breaker.StateDir)
	c.v4 = feedPrefixes(t, testPrefix2)
	if err := run(); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("seeded a replacement directory: %v", err)
	}
	if string(pairBytes(t, f.TargetOutput)) != testPrefix1+"\n" {
		t.Fatal("published after directory replacement")
	}
	assertMissing(t, breakerPath(t, f, "ipv4", "aggregate"))
}

func TestBreakerStateDirectorySwap(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"validated", "evaluated", "cold"} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			f := breakerFlags(t, TargetFile)
			dir := f.Breaker.StateDir
			path := breakerPath(t, f, "ipv4", "aggregate")
			var old []byte
			if phase != "cold" {
				putBaseline(t, f, testPrefix1, time.Unix(1, 0))
				old = pairBytes(t, path)
			}
			if err := f.CheckArtifactPaths(); err != nil {
				t.Fatal(err)
			}
			c := targetCovers{v4: feedPrefixes(t, testPrefix1+" "+testPrefix2)}
			var batch baselineBatch
			if phase != "validated" {
				var err error
				batch, err = evaluateCovers(t.Context(), &f, discardLogger(), nil, c)
				if err != nil {
					t.Fatal(err)
				}
				defer batch.close()
			}
			if phase != "cold" {
				if err := os.Rename(dir, dir+".old"); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if phase == "validated" {
				err := runTarget(t.Context(), f, discardLogger(), nil, c)
				if !errors.Is(err, ErrInvalidStartup) {
					t.Fatalf("replaced directory accepted as cold start: %v", err)
				}
				assertMissing(t, f.TargetOutput)
			} else {
				if err := WriteTargetOutput(t.Context(), f.TargetOutput, cover.RenderLines(c.v4), nil); err != nil {
					t.Fatal(err)
				}
				if err := persistBaselines(t.Context(), batch, fsio.SyncParent); !errors.Is(err, fsio.ErrArtifact) {
					t.Fatalf("saved after directory swap: %v", err)
				}
			}
			assertMissing(t, path)
			if old != nil && !bytes.Equal(old, pairBytes(t, filepath.Join(dir+".old", filepath.Base(path)))) {
				t.Fatal("original baseline changed")
			}
		})
	}
}

func TestBreakerRejectsStateModeChangeBeforePublication(t *testing.T) {
	t.Parallel()
	f := telemetryFlags(t)
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
	old := pairBytes(t, path)
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	// Change the directory mode between evaluation and publication, even when tests run as root.
	logger := slog.New(slog.NewTextHandler(new(bytes.Buffer), &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.MessageKey && a.Value.String() == "target render summary" {
				if err := os.Chmod(f.Breaker.StateDir, 0o750); err != nil {
					t.Error(err)
				}
			}

			return a
		},
	}))
	if code := ExecuteRuntime(t.Context(), f, "test", logger); code != 1 {
		t.Fatalf("exit %d after state mode change", code)
	}
	assertMissing(t, f.TargetOutput)
	if !bytes.Equal(old, pairBytes(t, path)) || string(pairBytes(t, f.LastSuccessFile)) != "previous" {
		t.Fatal("state advanced after rejected publication")
	}
}

func TestStreamedSeedWithSharedCacheParent(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, "192.0.2.0/24,UZ\n"); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	f := geofeedFlags(t)
	f.Multi.GeofeedSources = srv.URL
	f.Multi.AllowInsecureLoopback = true
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	parent := filepath.Join(t.TempDir(), "new")
	f.Multi.SourcesCacheDir = filepath.Join(parent, "sources")
	f.Breaker.StateDir = filepath.Join(parent, "state")
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatal(err)
	}
	assertMissing(t, parent)
	for _, mode := range []string{"seed", "fail"} {
		f.Breaker.ColdStart = mode
		if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if info, err := os.Stat(f.Multi.SourcesCacheDir); err != nil || !info.IsDir() {
			t.Fatalf("missing sources cache: %v", err)
		}
		if got := string(pairBytes(t, f.TargetOutput)); got != "192.0.2.0/24\n" {
			t.Fatalf("published %q", got)
		}
		checkBaseline(t, f, "ipv4", "aggregate", "192.0.2.0/24")
	}
}

func TestStreamedFileRejectsChangesBeforeRename(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"delete", "replace", "mode", "directory", "truncate", "overwrite", "terminator"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			f := geofeedFlags(t)
			f.Breaker = breakerFlags(t, TargetFile).Breaker
			path := putBaseline(t, f, "192.0.2.0/24", time.Unix(1, 0))
			old := pairBytes(t, path)
			writeBreakerFixture(t, f.TargetOutput, "previous")
			changed := false
			logger := renderLogger(func(attr slog.Attr) bool {
				if attr.Key == "candidate_hash" {
					changeBeforeRename(t, f, path, change)
					changed = true
				}

				return true
			})
			err := Run(t.Context(), f, "test", logger, nil)
			if !changed || !errors.Is(err, fsio.ErrArtifact) {
				t.Fatalf("changed=%t, expected rejected %s, got %v", changed, change, err)
			}
			assertStagingUnchanged(t, map[string][]byte{f.TargetOutput: []byte("previous")})
			switch change {
			case "delete":
				assertMissing(t, path)
			case "replace":
				assertStagingUnchanged(t, map[string][]byte{path: []byte("replacement")})
			case "directory":
				assertMissing(t, path)
				assertStagingUnchanged(t, map[string][]byte{filepath.Join(f.Breaker.StateDir+".old", filepath.Base(path)): old})
			default:
				assertStagingUnchanged(t, map[string][]byte{path: old})
			}
		})
	}
}

func changeBeforeRename(t *testing.T, f Flags, path, change string) {
	t.Helper()
	switch change {
	case "delete":
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	case "replace":
		writeBreakerFixture(t, path+".other", "replacement")
		if err := os.Rename(path+".other", path); err != nil {
			t.Fatal(err)
		}
	case "mode":
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
	case "directory":
		replaceBreakerDir(t, f.Breaker.StateDir)
	default:
		files, err := filepath.Glob(filepath.Join(filepath.Dir(f.TargetOutput), ".georoute-tmp-*"))
		if err != nil || len(files) != 1 {
			t.Fatalf("staged files: %v, %v", files, err)
		}
		data := map[string]string{"truncate": "", "overwrite": "192.0.2.0/25\n", "terminator": "192.0.2.0/24!"}
		writeBreakerFixture(t, files[0], data[change])
	}
}

func TestUnsignedOutputRechecksStateAfterSync(t *testing.T) {
	t.Parallel()
	for _, change := range []string{
		"directory", "delete", "replace", "mode", "truncate", "overwrite", "truncate-baseline", "overwrite-baseline",
	} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			f := stagingFlags(t, TargetFile, false)
			path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
			before := map[string][]byte{f.TargetOutput: []byte("previous")}
			if change == "truncate" || change == "overwrite" {
				before[path] = pairBytes(t, path)
			}
			writeBreakerFixture(t, f.TargetOutput, "previous")
			ops := targetOps{pair: defaultPairOps(), syncParent: fsio.SyncParent}
			ops.pair.syncFile = func(tmp *os.File) error {
				if err := tmp.Sync(); err != nil {
					return err
				}
				switch change {
				case "truncate":
					return tmp.Truncate(0)
				case "overwrite":
					_, err := tmp.WriteAt([]byte("192.0.2.0/25\n"), 0)

					return err
				case "truncate-baseline", "overwrite-baseline":
					data := pairBytes(t, path)
					if change == "truncate-baseline" {
						data = data[:0]
					} else {
						data[len(data)-1] ^= 1
					}
					writeBreakerFixture(t, path, string(data))
					before[path] = data
				default:
					changeBeforeRename(t, f, path, change)
				}

				return nil
			}
			c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
			if err := ops.run(t.Context(), f, discardLogger(), nil, c); !errors.Is(err, fsio.ErrArtifact) {
				t.Fatalf("accepted %s during sync: %v", change, err)
			}
			assertStagingUnchanged(t, before)
		})
	}
}

func TestMissingBaselineAppearsDuringSync(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"missing", "existing"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			f := stagingFlags(t, TargetFile, false)
			if state == "existing" {
				if err := os.Mkdir(f.Breaker.StateDir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			writeBreakerFixture(t, f.TargetOutput, "previous")
			before := map[string][]byte{f.TargetOutput: []byte("previous")}
			ops := targetOps{pair: defaultPairOps(), syncParent: fsio.SyncParent}
			ops.pair.syncFile = func(tmp *os.File) error {
				if err := tmp.Sync(); err != nil {
					return err
				}
				path := putBaseline(t, f, testPrefix2, time.Unix(1, 0))
				before[path] = pairBytes(t, path)

				return nil
			}
			c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
			err := ops.run(t.Context(), f, discardLogger(), nil, c)
			if len(before) != 2 || !errors.Is(err, fsio.ErrArtifact) || !strings.Contains(err.Error(), "before rename") {
				t.Fatalf("expected rejection before publication: %v", err)
			}
			assertStagingUnchanged(t, before)
		})
	}
}

func TestStreamedStdoutRejectsDamagedCandidate(t *testing.T) {
	for _, change := range []string{"truncate", "overwrite", "terminator"} {
		t.Run(change, func(t *testing.T) {
			stdout := captureStdout(t)
			f := breakerFlags(t, TargetFile)
			f.TargetOutput = TargetOutputStdout
			f.LastSuccessFile = filepath.Join(t.TempDir(), "last-success")
			writeBreakerFixture(t, f.LastSuccessFile, "previous")
			path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
			before := map[string][]byte{path: pairBytes(t, path), f.LastSuccessFile: []byte("previous")}
			covers := targetCovers{v4: feedPrefixes(t, testPrefix1+" "+testPrefix2)}
			batch, err := evaluateCovers(t.Context(), &f, discardLogger(), nil, covers)
			if err != nil {
				t.Fatal(err)
			}
			defer batch.close()
			out := multiOutput{target: TargetFile}
			render := func(file *os.File) error {
				out.startFile(file)
				for _, prefix := range covers.v4 {
					if stageErr := out.stage("", prefix); stageErr != nil {
						return stageErr
					}
				}
				if flushErr := out.flushFile(true); flushErr != nil {
					return flushErr
				}
				if change == "truncate" {
					return file.Truncate(0)
				}
				var offset int64
				if change == "terminator" {
					offset = out.size
				}
				_, writeErr := file.WriteAt([]byte{'X'}, offset)

				return writeErr
			}
			ctx := t.Context()
			c := multiCycle{flags: f, store: shardStore{base: t.TempDir()}}
			verified := false
			err = c.stageFile(ctx, render, func(file *os.File) error {
				verified = true

				return out.verifyFile(ctx, file)
			}, func() error {
				t.Error("reached beforeRename with a damaged candidate")

				return batch.beforeRename()
			})
			if err == nil {
				err = persistBaselines(ctx, batch, fsio.SyncParent)
			}
			if err == nil {
				err = finishCycle(ctx, f, nil, nil)
			}
			if !verified || !errors.Is(err, fsio.ErrArtifact) {
				t.Fatalf("expected staged stdout rejection: %v", err)
			}
			if info, statErr := stdout.Stat(); statErr != nil || info.Size() != 0 {
				t.Fatalf("unexpected stdout: %v, err=%v", info, statErr)
			}
			assertStagingUnchanged(t, before)
		})
	}
}

func TestMissingBaselineAppearsBeforeStdout(t *testing.T) {
	out := captureStdout(t)
	f := breakerFlags(t, TargetFile)
	f.TargetOutput = TargetOutputStdout
	if err := os.Mkdir(f.Breaker.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logger := renderLogger(func(attr slog.Attr) bool {
		if attr.Key == "candidate_hash" {
			putBaseline(t, f, testPrefix2, time.Unix(1, 0))
		}

		return true
	})
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	if err := runTarget(t.Context(), f, logger, nil, c); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("accepted competing baseline before stdout: %v", err)
	}
	if info, err := out.Stat(); err != nil || info.Size() != 0 {
		t.Fatalf("unexpected stdout: %v, err=%v", info, err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix2)
}

func TestMissingBaselineAppearsDuringSourceLoad(t *testing.T) {
	t.Parallel()
	f := geofeedFlags(t)
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	if err := os.Mkdir(f.Breaker.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := breakerPath(t, f, "ipv4", "aggregate")
	writeBreakerFixture(t, f.TargetOutput, "previous")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := os.WriteFile(path, []byte("competing baseline"), fsio.SecretFileMode); err != nil {
			t.Error(err)
		}
		if _, err := io.WriteString(w, "192.0.2.0/24,UZ\n"); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	f.Multi.GeofeedSources = srv.URL
	f.Multi.AllowInsecureLoopback = true
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("accepted competing baseline during source load: %v", err)
	}
	assertStagingUnchanged(t, map[string][]byte{f.TargetOutput: []byte("previous"), path: []byte("competing baseline")})
}

func TestStreamedFileBreakerCommit(t *testing.T) {
	t.Parallel()
	f := geofeedFlags(t)
	f.Multi.GoBGPPolicyFilter = ""
	f.Breaker = breakerFlags(t, TargetFile).Breaker
	f.Multi.BlocklistSources = writeConflictCSV(t, "192.0.2.0/25\n")
	run := func() error { return Run(t.Context(), f, "test", discardLogger(), nil) }
	f.DryRun = true
	if err := run(); err != nil {
		t.Fatal(err)
	}
	assertMissing(t, f.Breaker.StateDir)
	assertMissing(t, f.TargetOutput)
	f.DryRun = false
	if err := run(); err != nil {
		t.Fatal(err)
	}
	const want = "192.0.2.128/25"
	if got := string(pairBytes(t, f.TargetOutput)); got != want+"\n" {
		t.Fatalf("unfiltered file includes blocked addresses: %q", got)
	}
	if err := run(); err != nil {
		t.Fatalf("replay with committed baselines: %v", err)
	}
	for _, policy := range []string{"aggregate", "201"} {
		checkBaseline(t, f, "ipv4", policy, want)
	}
	assertMissing(t, breakerPath(t, f, "ipv6", "aggregate"))
	f.Multi.BlocklistSources = writeConflictCSV(t, "192.0.2.128/25\n")
	for _, dry := range []bool{true, false} {
		f.DryRun = dry
		err := run()
		if !errors.Is(err, errBreakerBlocked) || strings.Count(err.Error(), "drop_ratio_exceeded") != 2 {
			t.Fatalf("dry=%t: expected both keys to block replacement, got %v", dry, err)
		}
	}
	if got := string(pairBytes(t, f.TargetOutput)); got != want+"\n" {
		t.Fatalf("blocked file changed: %q", got)
	}
	f.Breaker.Override = true
	f.TargetOutput = t.TempDir()
	if err := run(); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("expected failed publication, got %v", err)
	}
	for _, policy := range []string{"aggregate", "201"} {
		checkBaseline(t, f, "ipv4", policy, want)
	}
}

func TestSignedPairRechecksStateBeforeEachRename(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"feed", "manifest"} {
		for _, change := range []string{"directory", "delete", "replace", "mode", "staged-bytes"} {
			t.Run(phase+"/"+change, func(t *testing.T) {
				t.Parallel()
				checkSignedPairState(t, phase, change)
			})
		}
	}
}

func checkSignedPairState(t *testing.T, phase, change string) {
	t.Helper()
	f := stagingFlags(t, TargetGoBGPFeed, true)
	c := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
		t.Fatal(err)
	}
	path := breakerPath(t, f, "ipv4", "aggregate")
	before := map[string][]byte{
		f.TargetOutput: pairBytes(t, f.TargetOutput),
		f.ManifestOut:  pairBytes(t, f.ManifestOut),
	}
	conflict := func() {
		if change != "staged-bytes" {
			changeBeforeRename(t, f, path, change)

			return
		}
		before[path] = pairBytes(t, path)
		output := f.TargetOutput
		if phase == "manifest" {
			output = f.ManifestOut
		}
		files, err := filepath.Glob(filepath.Join(filepath.Dir(output), ".georoute-tmp-*"))
		if err != nil || len(files) != 1 {
			t.Fatalf("staged files: %v, %v", files, err)
		}
		data := pairBytes(t, files[0])
		data[0] ^= 1
		writeBreakerFixture(t, files[0], string(data))
	}
	ops := targetOps{pair: defaultPairOps(), syncParent: fsio.SyncParent}
	syncs := 0
	ops.pair.syncFile = func(file *os.File) error {
		if err := file.Sync(); err != nil {
			return err
		}
		syncs++
		if phase == "feed" && syncs == 2 {
			conflict()
		}

		return nil
	}
	ops.pair.rename = func(dir *os.Root, src, dst string) error {
		if err := dir.Rename(src, dst); err != nil {
			return err
		}
		if strings.HasPrefix(src, ".georoute-tmp-") {
			if phase == "feed" || dst == filepath.Base(f.ManifestOut) {
				t.Fatal("published after breaker state changed")
			}
			conflict()
		}

		return nil
	}
	c.v4 = feedPrefixes(t, testPrefix1+" "+testPrefix2)
	want := fsio.ErrArtifact
	if change == "directory" {
		want = ErrInvalidStartup
	}
	err := ops.run(t.Context(), f, discardLogger(), nil, c)
	if !errors.Is(err, want) || errors.Is(err, errFeedRollback) ||
		!strings.Contains(err.Error(), "before "+phase+" rename") {
		t.Fatalf("state change before %s: %v", phase, err)
	}
	assertStagingUnchanged(t, before)
}

func TestBreakerIOSXETransaction(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		want  error
		phase string
		save  bool
	}{
		{iosxe.ErrRevertUnsupported, "probe", true},
		{iosxe.ErrApplyRejected, "apply", true},
		{iosxe.ErrPostcheckFailed, "verify", true},
		{iosxe.ErrConfirmUncertain, "confirm", true},
		{iosxe.ErrConfirmUncertain, "omit", false},
		{iosxe.ErrConfirmUncertain, "omit", true},
		{iosxe.ErrConfirmUncertain, "reverted", true},
		{nil, "success", true},
	} {
		f := breakerIOSXEApplyFlags(t)
		f.IOSXEAllowUnsafeNoRevert, f.IOSXERevertTimerMinutes = false, iosxe.DefaultRevertTimerMinutes
		f.IOSXESaveConfig = tc.save
		path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
		before := pairBytes(t, path)
		c := targetCovers{v4: feedPrefixes(t, testPrefix1+" "+testPrefix2)}
		candidate, err := iosxe.Render(f.IOSXEConfig(), c.v4)
		if err != nil {
			t.Fatal(err)
		}
		exchange := breakerTransactionExchange(t, tc.phase, candidate)
		ops := targetOps{syncParent: fsio.SyncParent}
		ops.exchange = func(ctx context.Context, script string) (string, string, error) {
			if !bytes.Equal(before, pairBytes(t, path)) {
				t.Fatal("baseline changed during transaction")
			}
			return exchange(ctx, script)
		}
		err = ops.run(t.Context(), f, discardLogger(), nil, c)
		if !errors.Is(err, tc.want) || bytes.Equal(before, pairBytes(t, path)) != (tc.want != nil) {
			t.Fatalf("phase=%s save=%t transaction error=%v want=%v", tc.phase, tc.save, err, tc.want)
		}
	}
}

func breakerTransactionExchange(t *testing.T, phase, candidate string) iosxe.SSHExchange {
	t.Helper()
	const idle = "%No Rollback Confirmed Change pending\n"
	state := ""
	return func(_ context.Context, script string) (string, string, error) {
		switch {
		case strings.Contains(script, "show archive\n"):
			if phase == "probe" {
				return "Archive feature not enabled", "", nil
			}
			return "The maximum archive configurations allowed is 10.\n" +
				"The next archive file will be named bootflash:archive-1\n" + idle, "", nil
		case strings.Contains(script, "show archive config rollback timer"):
			if phase == "omit" {
				return "Timer type: absolute timer\nTimer value: 5 min\n", "", nil
			}
			return idle, "", nil
		case strings.Contains(script, "configure terminal revert timer 5"):
			if phase == "apply" {
				return "% Invalid input", "", nil
			}
			if phase != "verify" {
				state = candidate
			}
		case strings.Contains(script, "show running-config"):
			return "edge#show running-config\n" + state + "\nend\nedge#exit\n", "", nil
		case strings.Contains(script, "configure confirm"):
			if phase == "confirm" {
				return idle, "", nil
			}
			if phase == "reverted" {
				state = ""
			}
		case strings.Contains(script, "write memory") && phase == "success":
			return "[OK]", "", nil
		case strings.Contains(script, "configure revert now") && phase == "verify":
		default:
			t.Fatalf("phase=%s unexpected script: %s", phase, script)
		}
		return "", "", nil
	}
}
