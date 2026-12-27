package providers

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFetcherDryRun(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte("cached")); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	fetcher := NewFetcher(cache, "", time.Second, true, true)
	spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "feed", CacheTTL: time.Hour, Validate: validateFixture}
	requireOpenFailure(t, fetcher, spec, ErrDownload)
	requireOpenFailure(t, fetcher, RequestSpec{URLOrPath: srv.URL}, ErrDownload)
	requireEmptyDir(t, dir)

	fetcher.DryRun = false
	file, release, err := fetcher.Open(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if cleanupErr := release(); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}
	fetcher.DryRun = true
	srv.Close()
	ref := cacheRef(t, cache)
	before, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []RequestSpec{spec, {URLOrPath: file}} {
		path, cleanup, openErr := fetcher.Open(t.Context(), source)
		if openErr != nil || path != file {
			t.Fatalf("read-only open = %q, err=%v", path, openErr)
		}
		if cleanupErr := cleanup(); cleanupErr != nil {
			t.Fatal(cleanupErr)
		}
	}
	spec.CacheTTL = 0
	requireOpenFailure(t, fetcher, spec, ErrDownload)
	after, err := os.Stat(file)
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("dry-run changed cache: %v, err=%v", after, err)
	}
	stale := time.Unix(1, 0)
	if chtimesErr := os.Chtimes(ref, stale, stale); chtimesErr != nil {
		t.Fatal(chtimesErr)
	}
	spec.CacheTTL = time.Hour
	requireOpenFailure(t, fetcher, spec, ErrDownload)
	got, err := os.ReadFile(file)
	if err != nil || string(got) != "cached" {
		t.Fatalf("stale cache = %q, err=%v", got, err)
	}
	entries, err := os.ReadDir(cache)
	if err != nil || len(entries) != 3 || entries[0].Name() != CacheLockName {
		t.Fatalf("dry-run created staging files: %v, err=%v", entries, err)
	}
}

func TestRejectedDownloadReportsCleanupFailure(t *testing.T) {
	t.Parallel()
	cache := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte("invalid")); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	fetcher := NewFetcher(cache, "", time.Second, false, true)
	spec := RequestSpec{
		URLOrPath: srv.URL,
		CacheKey:  "bgptools",
		CacheTTL:  time.Hour,
		Validate: func(*io.SectionReader) error {
			stages, err := filepath.Glob(filepath.Join(cache, ".staging-*"))
			if err != nil || len(stages) != 1 {
				t.Fatalf("staging directories: %v, err=%v", stages, err)
			}
			if writeErr := os.WriteFile(filepath.Join(stages[0], "keep"), nil, cacheFileMode); writeErr != nil {
				t.Fatal(writeErr)
			}

			return ErrFormat
		},
	}
	path, cleanup, err := fetcher.Open(t.Context(), spec)
	if path != "" || cleanup != nil || !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "remove temporary file") {
		t.Fatalf("expected validation and cleanup errors, got %q, %v", path, err)
	}
}

func validateFixture(r *io.SectionReader) error {
	_, err := io.Copy(io.Discard, r)

	return err
}

func cacheRef(t *testing.T, dir string) string {
	t.Helper()
	refs, err := filepath.Glob(filepath.Join(dir, "*.ref"))
	if err != nil || len(refs) != 1 {
		t.Fatalf("cache references = %v, err=%v", refs, err)
	}

	return refs[0]
}

func TestFetcherManagedStaging(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		key  string
	}{
		{name: "cached", key: "feed"},
		{name: "ephemeral"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache := filepath.Join(t.TempDir(), "sources")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				stages, err := filepath.Glob(filepath.Join(cache, ".staging-*"))
				if err != nil || len(stages) != 1 {
					t.Errorf("staging directories = %v, err=%v", stages, err)

					return
				}
				info, err := os.Lstat(stages[0])
				if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
					t.Errorf("unsafe staging directory: %v, err=%v", info, err)
				}
				if _, writeErr := w.Write([]byte("feed")); writeErr != nil {
					t.Errorf("write response: %v", writeErr)
				}
			}))
			t.Cleanup(srv.Close)
			fetcher := NewFetcher(cache, "", time.Second, false, true)
			spec := RequestSpec{URLOrPath: srv.URL, CacheKey: tc.key, CacheTTL: time.Hour, Validate: validateFixture}
			fetcher.MaxBytes = 3
			requireOpenFailure(t, fetcher, spec, ErrDownload)
			requireEmptyDir(t, cache)

			fetcher.MaxBytes = 4
			path, cleanup, err := fetcher.Open(t.Context(), spec)
			if err != nil {
				t.Fatal(err)
			}
			if tc.key == "" {
				stage := filepath.Dir(path)
				if filepath.Dir(stage) != cache || !strings.HasPrefix(filepath.Base(stage), ".staging-") {
					t.Fatalf("unexpected ephemeral path %q", path)
				}
			} else if filepath.Dir(path) != cache || filepath.Ext(path) != ".blob" {
				t.Fatalf("unexpected cache path %q", path)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != "feed" {
				t.Fatalf("download = %q, err=%v", got, err)
			}
			if cleanupErr := cleanup(); cleanupErr != nil {
				t.Fatal(cleanupErr)
			}
			if tc.key == "" {
				requireEmptyDir(t, cache)

				return
			}
			before, err := os.Stat(path)
			if err != nil || before.Mode().Perm() != cacheFileMode {
				t.Fatalf("published file: %v, err=%v", before, err)
			}
			// The smaller limit rejects the old entry before parsing.
			fetcher.MaxBytes = 3
			requireOpenFailure(t, fetcher, spec, ErrDownload)
			after, err := os.Stat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("failed refresh replaced cache: %v, err=%v", after, err)
			}
			entries, err := os.ReadDir(cache)
			if err != nil || len(entries) != 3 || entries[0].Name() != CacheLockName {
				t.Fatalf("published cache = %v, err=%v", entries, err)
			}
		})
	}
}

func TestCleanupPreservesReplacedStageDirectory(t *testing.T) {
	t.Parallel()
	stage, err := newStagingFile(t.TempDir(), os.CreateTemp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := stage.cleanup(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	dir := stage.root.Name()
	moved := dir + ".moved"
	if err = os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = stage.cleanup(); !errors.Is(err, ErrFormat) {
		t.Fatalf("expected changed directory error: %v", err)
	}
	requireEmptyDir(t, dir)
	requireEmptyDir(t, moved)
}

func TestFetcherRejectsUnmanagedStaging(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	if err := os.Symlink(t.TempDir(), cache); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("download started without managed storage")
	}))
	t.Cleanup(srv.Close)
	spec := RequestSpec{URLOrPath: srv.URL}
	requireOpenFailure(t, NewFetcher("", "", time.Second, false, true), spec, ErrConfig)
	requireOpenFailure(t, NewFetcher(cache, "", time.Second, false, true), spec, ErrDownload)
	requireOpenFailure(t, NewFetcher(cache+"/..", "", time.Second, false, true), spec, ErrDownload)
	requireOpenFailure(t, NewFetcher(dir+"/missing/..", "", time.Second, false, true), spec, ErrDownload)
	requireEmptyDir(t, cache)

	parent := filepath.Join(dir, "file")
	if err := os.WriteFile(parent, []byte("old"), cacheFileMode); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(parent, "cache")
	requireOpenFailure(t, NewFetcher(child, "", time.Second, false, true), spec, ErrDownload)
	broken := filepath.Join(dir, "broken")
	if err := os.Symlink("missing", broken); err != nil {
		t.Fatal(err)
	}
	child = filepath.Join(broken, "cache")
	requireOpenFailure(t, NewFetcher(child, "", time.Second, false, true), spec, ErrDownload)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 {
		t.Fatalf("unexpected output: %v, err=%v", entries, err)
	}
}

func TestStagingCreationFailure(t *testing.T) {
	t.Parallel()
	cache := t.TempDir()
	missing := filepath.Join(cache, "missing")
	tmp, err := newStagingFile(missing, os.CreateTemp)
	if tmp != nil || !errors.Is(err, ErrDownload) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing cache: tmp=%v, err=%v", tmp, err)
	}
	deny := func(string, string) (*os.File, error) {
		return nil, os.ErrPermission
	}
	tmp, err = newStagingFile(cache, deny)
	if tmp != nil || !errors.Is(err, ErrDownload) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("file creation denied: tmp=%v, err=%v", tmp, err)
	}
	requireEmptyDir(t, cache)
}

func requireOpenFailure(t *testing.T, fetcher *Fetcher, spec RequestSpec, want error) {
	t.Helper()
	path, cleanup, err := fetcher.Open(t.Context(), spec)
	if !errors.Is(err, want) || path != "" || cleanup != nil {
		t.Fatalf("Open = %q, cleanup=%t, err=%v, want no file and %v", path, cleanup != nil, err, want)
	}
}

func requireEmptyDir(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected empty %q, got %v, err=%v", path, entries, err)
	}
}
