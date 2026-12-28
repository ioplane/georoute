package app

import (
	"context"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func assertConfigRejected(t *testing.T, args ...string) {
	t.Helper()
	dir := t.TempDir()
	args = append(args,
		"--lock-file="+filepath.Join(dir, "lock"),
		"--cache-file="+filepath.Join(dir, "cache"),
		"--last-success-file="+filepath.Join(dir, "success"),
		"--feed-url=://invalid",
		"--retry-attempts=1",
	)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if code := RunCLI(ctx, args, "test"); code != 2 {
		t.Errorf("RunCLI(%v) = %d, want configuration error 2", args, code)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("startup wrote files: %v, err=%v", files, err)
	}
}

func TestRejectInvalidHTTPFlags(t *testing.T) {
	t.Setenv("GEOROUTE_HTTP_ADDR", "")
	assertConfigRejected(t, "--enable-pprof", "--refresh-interval=1m")
	for _, addr := range []string{
		":9100", "0.0.0.0:9100", "[::]:9100", "192.0.2.1:9100", "[2001:db8::1]:9100",
		"example.invalid:9100", "localhost.:9100", "127.0.0.1", "localhost:", "[::1]:65536",
	} {
		assertConfigRejected(t, "--enable-pprof", "--refresh-interval=1m", "--http-addr="+addr)
	}
	for _, interval := range []string{"0", "-1m"} {
		assertConfigRejected(t, "--http-addr=127.0.0.1:0", "--refresh-interval="+interval)
	}
	t.Setenv("GEOROUTE_ENABLE_PPROF", "true")
	t.Setenv("GEOROUTE_HTTP_ADDR", "192.0.2.1:9100")
	assertConfigRejected(t, "--refresh-interval=1m")
}

func TestDaemonHTTPFlags(t *testing.T) {
	t.Parallel()
	metricsOnly := Flags{Country: "RU", RefreshInterval: time.Minute, HTTPAddr: "192.0.2.1:9100"}
	metricsOnly.ApplyDefaults()
	if err := ValidateStartup(metricsOnly); err != nil {
		t.Fatalf("metrics without pprof: %v", err)
	}
	metricsOnly.EnablePprof = true
	if err := ValidateStartup(metricsOnly); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("pprof on non-loopback address: %v", err)
	}
	for _, addr := range []string{"127.0.0.1:0", "127.0.0.2:0", "[::1]:0", "localhost:0"} {
		var f Flags
		fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
		RegisterMainFlags(fs, &f, new(bool))
		if err := fs.Parse([]string{"--http-addr=" + addr, "--enable-pprof", "--refresh-interval=1m"}); err != nil {
			t.Fatal(err)
		}
		f.ApplyDefaults()
		if err := ValidateStartup(f); err != nil {
			t.Fatalf("valid pprof address %q: %v", addr, err)
		}
	}
}

func TestRunRejectsSingleSourceGuards(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("unexpected RIPE request")
	}))
	defer srv.Close()
	for name, multi := range map[string]MultiSourceFlags{
		"require-dfz-announced":  {RequireDFZAnnounced: true},
		"blocklist-sources":      {BlocklistSources: "blocks.txt"},
		"rpki-vrp-source":        {RPKIVRPSource: "vrps.json"},
		"asn-catalog":            {ASNCatalogSource: "asns.csv"},
		"exclude-provider-types": {ExcludeProviderTypes: "vpn"},
		"policy-by-provider":     {PolicyByProvider: true},
	} {
		f := Flags{Source: SourceRIPE, Country: "UZ", FeedURL: srv.URL, Multi: multi}
		err := Run(t.Context(), f, "test", discardLogger(), nil)
		if !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), "--"+name) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestSingleSourceRejectsMultiSourceGuards(t *testing.T) {
	for _, source := range []string{SourceRIPE, SourceIPIntel} {
		for _, tc := range []struct{ name, value string }{
			{"blocklist-sources", "blocks.txt"},
			{"require-dfz-announced", "true"},
			{"require-dfz-announced", "false"},
			{"rpki-vrp-source", "vrps.json"},
			{"asn-catalog", "asns.csv"},
			{"exclude-provider-types", "vpn"},
			{"policy-by-provider", "true"},
			{"policy-by-provider", "false"},
			{"exclude-special-use", "true"},
			{"exclude-special-use", "false"},
			{"exclude-documentation", "true"},
			{"exclude-documentation", "false"},
			{"strict-ipv6-global", "true"},
			{"strict-ipv6-global", "false"},
		} {
			t.Run(source+"/"+tc.name+"="+tc.value, func(t *testing.T) {
				args := []string{"--source=" + source, "--target=file", "--mode=render"}
				if source == SourceIPIntel {
					args = append(args, "--ipintel-url=https://example.invalid", "--ipintel-token-file=missing")
				}
				out := filepath.Join(t.TempDir(), "feed")
				args = append(args, "--target-output="+out)
				assertConfigRejected(t, append(args, "--"+tc.name+"="+tc.value)...)
				t.Setenv(FlagEnvName(tc.name), tc.value)
				assertConfigRejected(t, args...)
				assertMissing(t, out)
			})
		}
	}
	assertConfigRejected(t, "--blocklist-sources=")
}

func TestModeAliasConflicts(t *testing.T) {
	assertConfigRejected(t, "--mode=")
	assertConfigRejected(t, "--target-mode=")
	for _, tc := range []struct {
		name string
		mode string
		alt  string
		args []string
	}{
		{"cli", "", "", []string{"--mode=render", "--target-mode=apply"}},
		{"cli reversed", "", "", []string{"--target-mode=render", "--mode=apply"}},
		{"env", "render", "apply", nil},
		{"mode cli", "", "apply", []string{"--mode=render"}},
		{"target-mode cli", "apply", "", []string{"--target-mode=render"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GEOROUTE_MODE", tc.mode)
			t.Setenv("GEOROUTE_TARGET_MODE", tc.alt)
			assertConfigRejected(t, tc.args...)

			var f Flags
			fs := flag.NewFlagSet("mode", flag.ContinueOnError)
			RegisterMainFlags(fs, &f, new(bool))
			err := fs.Parse(tc.args)
			if err == nil {
				err = ApplyEnv(fs)
			}
			if err == nil || f.TargetMode != TargetModeRender {
				t.Fatalf("conflict overwrote first mode: mode=%q, err=%v", f.TargetMode, err)
			}
		})
	}
}

func TestModeAliasPrecedence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode string
		alt  string
		args []string
	}{
		{"apply", "render", []string{"--mode=render"}},
		{"render", "apply", []string{"--target-mode=render"}},
		{"", "", []string{"--target-mode=render", "--mode=render"}},
		{"render", "render", nil},
		{"", "render", nil},
		{"render", " ", nil},
	} {
		var f Flags
		fs := flag.NewFlagSet("mode", flag.ContinueOnError)
		RegisterMainFlags(fs, &f, new(bool))
		if err := fs.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		env := map[string]string{"GEOROUTE_MODE": tc.mode, "GEOROUTE_TARGET_MODE": tc.alt}
		err := ApplyEnvLookup(fs, func(name string) (string, bool) {
			value, ok := env[name]

			return value, ok
		})
		if err != nil || f.TargetMode != TargetModeRender {
			t.Fatalf("%+v: mode=%q, err=%v", tc, f.TargetMode, err)
		}
	}
}

func assertMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no output at %s, got %v", path, err)
	}
}

func TestStartupPathCollisions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	out := filepath.Join(dir, "feed")
	for _, name := range []string{
		"frr-conf", "lock-file", "cache-file", "last-success-file", "extras-v4-file", "extras-v6-file",
		"bgptools-output", "gobgp-exclude-file", "manifest-key-file", "manifest-out",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var f Flags
			fs := flag.NewFlagSet("paths", flag.ContinueOnError)
			RegisterMainFlags(fs, &f, new(bool))
			if err := fs.Parse([]string{"--target-output=" + out, "--" + name + "=" + dir + "/./feed"}); err != nil {
				t.Fatal(err)
			}
			f.ApplyDefaults()
			assertPathConflict(t, f, "--target-output", "--"+name)
			assertMissing(t, out)
		})
	}
}

func assertPathConflict(t *testing.T, f Flags, first, second string) {
	t.Helper()
	err := ValidateStartup(f)
	if !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), first) ||
		!strings.Contains(err.Error(), second) {
		t.Fatalf("want conflict between %s and %s, got %v", first, second, err)
	}
}

func TestStartupSymlinkCollisions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	f := Flags{Country: "UZ", TargetOutput: link, KeyFile: key}
	f.ApplyDefaults()
	assertPathConflict(t, f, "--manifest-key-file", "--target-output")
	for _, name := range []string{"manifest-key-file", "manifest-out", "gobgp-exclude-file"} {
		assertConfigRejected(t, "--target=gobgp-feed", "--mode=render", "--target-output="+link,
			"--manifest-out="+filepath.Join(dir, "manifest"), "--"+name+"="+key)
	}
	if data, err := os.ReadFile(key); err != nil || string(data) != "previous" {
		t.Fatalf("key changed: %q, err=%v", data, err)
	}
	if target, err := os.Readlink(link); err != nil || target != key {
		t.Fatalf("output link changed: %q, err=%v", target, err)
	}
	f.TargetOutput = TargetOutputStdout
	f.BGPToolsOutput = filepath.Join(alias, "new", "out")
	f.GoBGPExcludeFile = filepath.Join(dir, "new", "out")
	assertPathConflict(t, f, "--bgptools-output", "--gobgp-exclude-file")
	assertMissing(t, filepath.Join(dir, "new"))
	f.BGPToolsCache = dir
	for _, name := range []string{"table.jsonl", "cache.ref", "cache.blob", ".georoute-cache.lock"} {
		f.BGPToolsOutput = filepath.Join(alias, name)
		assertPathConflict(t, f, "--bgptools-output", "--bgptools-cache-dir")
		assertMissing(t, f.BGPToolsOutput)
	}
}

func TestStartupSymlinkedPWD(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "current")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PWD", link)
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := Flags{Country: "UZ", TargetOutput: "key", KeyFile: key}
	f.ApplyDefaults()
	assertPathConflict(t, f, "--target-output", "--manifest-key-file")
	manifest := filepath.Join(dir, "manifest")
	assertConfigRejected(t, "--target=gobgp-feed", "--mode=render", "--target-output=key",
		"--manifest-key-file="+key, "--manifest-out="+manifest)
	assertMissing(t, manifest)
	if data, err := os.ReadFile(key); err != nil || string(data) != "previous" {
		t.Fatalf("key changed: %q, err=%v", data, err)
	}
}

func TestStartupMissingDirectoryBeforeDotDot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "new")
	lock := filepath.Join(dir, "lock")
	feed := filepath.Join(realDir, "feed")
	args := []string{
		"--target=file", "--mode=render", "--feed-url=://invalid", "--retry-attempts=1",
		"--lock-file=" + lock, "--cache-file=" + filepath.Join(missing, "cache"),
		"--target-output=" + missing + "/../link/feed", "--last-success-file=" + feed,
	}
	if code := RunCLI(t.Context(), args, "test"); code != 2 {
		t.Errorf("RunCLI(%v) = %d, want configuration error 2", args, code)
	}
	assertMissing(t, lock)
	assertMissing(t, missing)
	assertMissing(t, feed)
}

func TestStartupUnresolvablePaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	dangling := filepath.Join(dir, "dangling")
	loop := filepath.Join(dir, "loop")
	if err := os.Symlink(missing, dangling); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dangling, filepath.Join(dangling, "feed"), loop, filepath.Join(loop, "feed")} {
		f := Flags{Country: "UZ", TargetOutput: path}
		f.ApplyDefaults()
		err := ValidateStartup(f)
		if !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), "--target-output") {
			t.Fatalf("accepted unresolved path %q: %v", path, err)
		}
		assertConfigRejected(t, "--target-output="+path)
	}
	assertMissing(t, missing)
}

func TestStartupRelativePaths(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	f := Flags{Country: "UZ", TargetOutput: "feed", CacheFile: filepath.Join(dir, "feed")}
	f.ApplyDefaults()
	assertPathConflict(t, f, "--target-output", "--cache-file")
	assertMissing(t, f.CacheFile)
	f.TargetOutput = TargetOutputStdout
	f.ExtrasV4File = "-"
	if err := ValidateStartup(f); err != nil {
		t.Fatalf("stdout conflicts with a file: %v", err)
	}
}

func TestStartupMissingWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	f := Flags{TargetOutput: "feed"}
	if err := f.CheckArtifactPaths(); !errors.Is(err, os.ErrNotExist) || !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("expected absolute path error, got %v", err)
	}
	assertMissing(t, filepath.Join(dir, "feed"))
}

func TestCycleRechecksPaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := Flags{Country: "UZ", Target: TargetFile, TargetMode: TargetModeRender, FeedURL: "://invalid"}
	f.CacheFile = filepath.Join(dir, "cache")
	f.TargetOutput = filepath.Join(dir, "feed")
	f.ApplyDefaults()
	if err := ValidateStartup(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.CacheFile, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.CacheFile, f.TargetOutput); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("expected path conflict before fetch, got %v", err)
	}
	if got, err := os.ReadFile(f.TargetOutput); err != nil || string(got) != "previous" {
		t.Fatalf("cycle changed file: %q, err=%v", got, err)
	}
}
