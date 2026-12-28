package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func packageFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func packageBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestBuildManpage(t *testing.T) {
	t.Chdir(t.TempDir())
	src := []byte(".TH GEOROUTE 1\n")
	packageFixture(t, "docs/man/georoute.1", src)
	const out = "dist/man/georoute.1.gz"
	for _, epoch := range []string{"", "1700000000"} {
		build := func() []byte {
			t.Helper()
			if err := run([]string{"build-manpage"}, "", epoch); err != nil {
				t.Fatal(err)
			}
			return packageBytes(t, out)
		}
		data := build()
		if !bytes.Equal(data, build()) {
			t.Fatal("manpage bytes changed")
		}
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if reader.Name != "georoute.1" || (epoch == "" && !reader.ModTime.IsZero()) ||
			(epoch != "" && reader.ModTime.Unix() != 1700000000) {
			t.Fatalf("unexpected header: %+v", reader.Header)
		}
		got, err := io.ReadAll(reader)
		if err != nil || !bytes.Equal(got, src) {
			t.Fatalf("manpage %q: %v", got, err)
		}
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBuildFreeBSDPackage(t *testing.T) {
	t.Chdir(t.TempDir())
	packageFixture(t, "manual", []byte(".TH GEOROUTE 1\n"))
	if err := run([]string{"build-manpage", "-src", "manual", "-out", "man.gz"}, "", "1700000000"); err != nil {
		t.Fatal(err)
	}
	payload := map[string]string{
		"/usr/local/bin/georoute":                        "binary",
		"/usr/local/etc/georoute/georoute.env.example":   "repo/deploy/systemd/georoute.env.example",
		"/usr/local/share/doc/georoute/CHANGELOG.md":     "repo/CHANGELOG.md",
		"/usr/local/share/doc/georoute/LICENSE":          "repo/LICENSE",
		"/usr/local/share/doc/georoute/README.md":        "repo/README.md",
		"/usr/local/share/doc/georoute/frr-snippet.conf": "repo/deploy/examples/frr-snippet.conf",
		"/usr/local/share/man/man1/georoute.1.gz":        "man.gz",
	}
	for _, path := range payload {
		if path != "man.gz" {
			packageFixture(t, path, []byte(path))
		}
	}
	for _, tc := range []struct{ arch, abi, legacy, version string }{
		{"amd64", "FreeBSD:*:amd64", "freebsd:*:x86:64", "v2.2.1"},
		{"arm64", "FreeBSD:*:aarch64", "freebsd:*:aarch64:64", "2.2.1-rc.1+build.2"},
	} {
		args := []string{
			"build-freebsd-pkg", "-version", tc.version, "-arch", tc.arch, "-binary", "binary",
			"-man", "man.gz", "-repo-root", "repo", "-out", "dist/test.pkg",
		}
		build := func() []byte {
			t.Helper()
			if err := run(args, "", "1700000000"); err != nil {
				t.Fatal(err)
			}
			return packageBytes(t, "dist/test.pkg")
		}
		raw := build()
		if !bytes.Equal(raw, build()) {
			t.Fatal("package bytes changed")
		}
		verifyFreeBSDPackage(t, raw, payload, "georoute", tc.abi, tc.legacy, strings.TrimPrefix(tc.version, "v"))
	}
}

func verifyFreeBSDPackage(t *testing.T, raw []byte, payload map[string]string, pkg, abi, legacy, version string) {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(gz)
	if err != nil || gz.ModTime.Unix() != 1700000000 {
		t.Fatalf("gzip header or checksum: %v, %v", gz.Header, err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(bytes.NewReader(data))
	names := make([]string, 0, 2+len(payload))
	names = append(names, "+COMPACT_MANIFEST", "+MANIFEST")
	for name := range payload {
		names = append(names, name)
	}
	slices.Sort(names[2:])
	var manifests [2]map[string]any
	files := make(map[string]any)
	size := 0
	for i, name := range names {
		h, nextErr := tr.Next()
		if nextErr != nil {
			t.Fatal(nextErr)
		}
		mode := int64(0o644)
		if name == "/usr/local/bin/"+pkg {
			mode = 0o755
		}
		if h.Name != name || h.Typeflag != tar.TypeReg || h.Mode != mode || h.ModTime.Unix() != 1700000000 ||
			h.Uid != 0 || h.Gid != 0 || h.Uname != "root" || h.Gname != "wheel" {
			t.Fatalf("expected %s, got %+v", name, h)
		}
		body, readErr := io.ReadAll(tr)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if i < len(manifests) {
			if err := json.Unmarshal(body, &manifests[i]); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if !bytes.Equal(body, packageBytes(t, payload[name])) {
			t.Fatalf("wrong payload for %s", name)
		}
		files[name] = fmt.Sprintf("1$%x", sha256.Sum256(body))
		size += len(body)
	}
	if _, err := tr.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("unexpected tar tail: %v", err)
	}
	compact, full := manifests[0], manifests[1]
	expected := map[string]any{
		"name": pkg, "origin": "net/" + pkg, "version": version, "abi": abi, "arch": legacy,
		"prefix": "/usr/local", "flatsize": float64(size), "licenselogic": "single", "licenses": []any{"MIT"},
		"categories": []any{"net"}, "maintainer": "Pavel Lavrukhin <46395539+dantte-lp@users.noreply.github.com>",
		"www": "https://github.com/ioplane/georoute", "comment": compact["comment"], "desc": compact["desc"],
	}
	comment, _ := compact["comment"].(string)
	desc, _ := compact["desc"].(string)
	if pkg == "grctl" && (comment != "Operator CLI for the GeoRoute control plane" || desc != "Control and inspect GeoRoute daemons over gRPC, UDS and HTTPS.") {
		t.Fatal(compact)
	}
	if comment == "" || desc == "" || !reflect.DeepEqual(compact, expected) {
		t.Fatalf("invalid compact manifest: %v", compact)
	}
	expected["files"] = files
	if !reflect.DeepEqual(full, expected) {
		t.Fatalf("invalid full manifest: %v", full)
	}
}

func TestPackageRejectsInvalidInputs(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, path := range []string{
		"bin", "docs/man/georoute.1", "README.md", "LICENSE", "CHANGELOG.md",
		"deploy/systemd/georoute.env.example", "deploy/examples/frr-snippet.conf", "out",
	} {
		packageFixture(t, path, []byte(path))
	}
	if err := run([]string{"build-manpage", "-out", "page.gz"}, "", ""); err != nil {
		t.Fatal(err)
	}
	packageFixture(t, "empty", nil)
	packageFixture(t, "huge", make([]byte, (1<<20)+1))
	if err := os.Symlink("bin", "link"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("docs", "dirlink"); err != nil {
		t.Fatal(err)
	}
	reject := func(epoch string, args ...string) {
		t.Helper()
		if err := run(args, "", epoch); err == nil {
			t.Fatalf("accepted %v (epoch %q)", args, epoch)
		}
		if string(packageBytes(t, "out")) != "out" {
			t.Fatal("replaced existing output")
		}
	}
	for _, path := range []string{"", "empty", "huge", "link", "dirlink/man/georoute.1", "docs/../bin", "docs", "missing"} {
		reject("", "build-manpage", "-out", "out", "-src", path)
	}
	for _, epoch := range []string{"-1", "bad", "4294967296"} {
		reject(epoch, "build-manpage", "-out", "out")
	}
	reject("", "build-manpage", "-out", "link")
	reject("", "build-manpage", "-src", "out", "-out", "./out")
	reject("", "build-manpage", "-out", "dirlink/page.gz")
	reject("", "build-manpage", "-out", "docs/../out")
	reject("", "build-manpage", "-out", "out", "extra")
	reject("", "build-manpage", "-unknown")
	reject("", "build-freebsd-pkg")
	base := []string{"build-freebsd-pkg", "-version", "1.2.3", "-arch", "amd64", "-binary", "bin", "-man", "page.gz", "-out", "out"}
	for _, value := range []string{"", "vv1.2.3", "1.2", "1.02.3", "1.2.3-01", "1.2.3 ", "1.2.3+", "1.2.3+bad..id"} {
		reject("", append(slices.Clone(base), "-version", value)...)
	}
	for _, opt := range [][]string{
		{"-arch", "386"},
		{"-binary", "missing"},
		{"-man", "missing"},
		{"-binary", "link"},
		{"-man", "link"},
		{"-repo-root", "dirlink"},
		{"-repo-root", "missing"},
		{"-out", ""},
		{"-out", "link"},
		{"-out", "bin"},
		{"-repo-root", "docs/.."},
		{"extra"},
	} {
		reject("", append(slices.Clone(base), opt...)...)
	}
}

func TestPackageRejectsOversizedFiles(t *testing.T) {
	for _, tc := range []struct {
		path  string
		limit int64
	}{
		{"binary", 128 << 20},
		{"man.gz", 8 << 20},
		{"repo/README.md", 8 << 20},
	} {
		t.Run(tc.path, func(t *testing.T) {
			t.Chdir(t.TempDir())
			for _, path := range []string{
				"binary", "man.gz", "repo/README.md", "repo/LICENSE", "repo/CHANGELOG.md",
				"repo/deploy/systemd/georoute.env.example", "repo/deploy/examples/frr-snippet.conf", "out",
			} {
				packageFixture(t, path, []byte(path))
			}
			// A sparse file exercises the production limit without a large allocation.
			if err := os.Truncate(tc.path, tc.limit+1); err != nil {
				t.Fatal(err)
			}
			err := run([]string{
				"build-freebsd-pkg", "-version", "1.2.3", "-arch", "amd64",
				"-binary", "binary", "-man", "man.gz", "-repo-root", "repo", "-out", "out",
			}, "", "")
			if !errors.Is(err, errPackageInput) || !strings.Contains(err.Error(), tc.path) {
				t.Fatalf("expected size rejection for %s, got %v", tc.path, err)
			}
			if string(packageBytes(t, "out")) != "out" {
				t.Fatal("failed build replaced existing package")
			}
		})
	}
}

func TestPackageRejectsSpecialOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	packageFixture(t, "manual", []byte(".TH GEOROUTE 1\n"))
	if err := syscall.Mkfifo("out", 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"build-manpage", "-src", "manual", "-out", "out"}, "", ""); !errors.Is(err, errPackageInput) {
		t.Fatalf("expected FIFO rejection, got %v", err)
	}
	info, err := os.Lstat("out")
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("replaced FIFO: %v, %v", info, err)
	}
	entries, err := os.ReadDir(".")
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected staging files: %v, %v", entries, err)
	}
}

func TestPackageRejectsRepoSymlink(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, path := range []string{
		"binary", "man.gz", "repo/README.md", "repo/LICENSE", "repo/CHANGELOG.md",
		"outside/systemd/georoute.env.example", "outside/examples/frr-snippet.conf", "out",
	} {
		packageFixture(t, path, []byte(path))
	}
	if err := os.Symlink("../outside", "repo/deploy"); err != nil {
		t.Fatal(err)
	}
	err := run([]string{
		"build-freebsd-pkg", "-version", "1.2.3", "-arch", "amd64",
		"-binary", "binary", "-man", "man.gz", "-repo-root", "repo", "-out", "out",
	}, "", "")
	if !errors.Is(err, errPackageInput) || string(packageBytes(t, "out")) != "out" {
		t.Fatalf("expected repo symlink rejection and unchanged output, got %v", err)
	}
}

func TestGrctlPackage(t *testing.T) {
	t.Chdir(t.TempDir())
	packageFixture(t, "docs/man/grctl.1", []byte(".TH GRCTL 1\n"))
	if err := buildPackage([]string{"build-manpage", "-src", "docs/man/grctl.1", "-out", "man.gz"}, ""); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(packageBytes(t, "man.gz")))
	if err != nil {
		t.Fatal(err)
	}
	if gz.Name != "grctl.1" || gz.Close() != nil {
		t.Fatal(gz.Name)
	}
	payload := map[string]string{"/usr/local/bin/grctl": "binary", "/usr/local/share/man/man1/grctl.1.gz": "man.gz", "/usr/local/share/doc/grctl/CHANGELOG.md": "CHANGELOG.md", "/usr/local/share/doc/grctl/README.md": "README.md", "/usr/local/share/doc/grctl/LICENSE": "LICENSE"}
	for _, path := range payload {
		if path != "man.gz" {
			packageFixture(t, path, []byte(path))
		}
	}
	args := []string{"build-freebsd-pkg", "-version", "2.2.1", "-arch", "amd64", "-binary", "binary", "-man", "man.gz", "-out", "test.pkg", "-package", "grctl"}
	if err = buildPackage(args, "1700000000"); err != nil {
		t.Fatal(err)
	}
	verifyFreeBSDPackage(t, packageBytes(t, "test.pkg"), payload, "grctl", "FreeBSD:*:amd64", "freebsd:*:x86:64", "2.2.1")
	args[len(args)-1] = "other"
	if buildPackage(args, "") == nil {
		t.Fatal("unknown package")
	}
}
