package repoquality

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseCoverage(t *testing.T) {
	t.Parallel()
	const (
		header  = "mode: atomic\n"
		file    = moduleImportPrefix + "internal/app/app.go:"
		row     = file + "3.1,4.2 3 12\n"
		profile = header + row + file + "4.3,5.2 0 1\n" + moduleImportPrefix + "internal/app/config.go:7.1,9.2 7 0\n"
	)
	tracked := map[string]bool{"internal/app/app.go": true, "internal/app/config.go": true}
	counts, err := parseCoverage(profile, tracked)
	if err != nil || len(counts) != 2 || counts["internal/app/app.go"] != (statementCounts{covered: 3, total: 3}) ||
		counts["internal/app/config.go"] != (statementCounts{total: 7}) {
		t.Fatalf("file coverage: %v, %v", counts, err)
	}
	for _, bad := range []string{
		"", header, "mode: count\n" + row, row, header + row + row, header + row + "\n",
		header + row + "truncated", header + "outside.go:3.1,4.2 2 0",
		header + moduleImportPrefix + "../app.go:3.1,4.2 2 0",
		header + moduleImportPrefix + "internal/app/app_test.go:3.1,4.2 2 0",
		header + row + moduleImportPrefix + "internal/app/nonexistent.go:1.1,2.1 10000 1",
		header + file + "3,4 1 1", header + file + "3.1,4.2 1 -1",
		header + file + "3.1,2.1 1 1", header + file + "3.2,3.1 1 1",
		header + file + "1.1,4294967296.1 1 1",
		header + file + "3.1,4.2 4294967296 0", header + file + "3.1,4.2 1 4294967296",
	} {
		if got, parseErr := parseCoverage(bad, tracked); parseErr == nil || got != nil {
			t.Errorf("accepted invalid profile %q: %v", bad, got)
		}
	}
}

func coverageExceptApp(t *testing.T, dir string) ([]string, string) {
	t.Helper()
	writeCoverageFixture(t, dir, "internal/app/app.go", "package app\nfunc run() { return }")
	files := []string{"internal/app/app.go", "internal/only/only_test.go"}
	var profile strings.Builder
	profile.WriteString("mode: atomic\n")
	for pkg, floor := range coverageFloors() {
		if pkg != pkgApp {
			writeCoverageFixture(t, dir, pkg+"/main.go", "package main\nfunc main() { return }")
			files = append(files, pkg+"/main.go")
			_, _ = fmt.Fprintf(&profile, "%s%s/main.go:1.1,2.1 %d 3\n", moduleImportPrefix, pkg, floor)
			_, _ = fmt.Fprintf(&profile, "%s%s/main.go:2.1,3.1 %d 0\n", moduleImportPrefix, pkg, 100-floor)
		}
	}

	return files, profile.String()
}

func writeCoverageFixture(t *testing.T, dir, file, content string) {
	t.Helper()
	name := filepath.Join(dir, file)
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCoverageRequiresEveryFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const (
		config  = "internal/app/config.go"
		name    = "coverage.out"
		missing = "missing statement coverage"
	)
	files, profile := coverageExceptApp(t, dir)
	files = append(files, config)
	profile += moduleImportPrefix + "internal/app/app.go:3.1,4.2 3 1\n"
	for _, tc := range []struct {
		source   string
		row      string
		wantPath string
		want     string
	}{
		{"package app\nfunc load() { return }", "", config, missing},
		{"package app\ntype C int\nfunc (C) load() { return }", "0 1", config, missing},
		{"package app\nvar load = func() int { return 1 }", "", config, missing},
		{"package app\nfunc load() { return }", "7 0", pkgApp, "30.00% (3/10 statements"},
		{"//go:build ignore\n\npackage app\nfunc load() { return }", "", "", ""},
		{"package app\ntype C int\nconst limit = 1", "", "", ""},
		{"package app\nfunc stub()\nfunc empty() {}\nfunc _() { return }", "", "", ""},
	} {
		writeCoverageFixture(t, dir, config, tc.source)
		data := profile
		if tc.row != "" {
			data += moduleImportPrefix + config + ":7.1,9.2 " + tc.row + "\n"
		}
		writeCoverageFixture(t, dir, name, data)
		var report Report
		if err := checkCoverage(dir, name, files, &report); err != nil {
			t.Fatal(err)
		}
		if tc.want == "" {
			if len(report.Diagnostics) != 0 {
				t.Errorf("unexpected diagnostics for %q: %v", tc.source, report.Diagnostics)
			}

			continue
		}
		if len(report.Diagnostics) != 1 || report.Diagnostics[0].Path != tc.wantPath ||
			!strings.Contains(report.Diagnostics[0].Message, tc.want) {
			t.Errorf("source %q, row %q: want %s %q, got %v", tc.source, tc.row, tc.wantPath, tc.want, report.Diagnostics)
		}
	}
}

func TestCoverageRejectsNonInstrumentableFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const file = "internal/app/excluded.go"
	files, profile := coverageExceptApp(t, dir)
	files = append(files, file)
	profile += moduleImportPrefix + "internal/app/app.go:3.1,4.2 3 1\n"
	for _, tc := range []struct {
		source string
		counts string
	}{
		{"//go:build ignore\n\npackage app\nfunc load() { return }", "1 1"},
		{"//go:build ignore\n\npackage app\nfunc load() { return }", "0 0"},
		{"package app\ntype C int", "1 1"},
	} {
		writeCoverageFixture(t, dir, file, tc.source)
		writeCoverageFixture(t, dir, "coverage.out", profile+moduleImportPrefix+file+":4.13,4.23 "+tc.counts+"\n")
		var report Report
		err := checkCoverage(dir, "coverage.out", files, &report)
		if !errors.Is(err, errCoverage) || !strings.Contains(err.Error(), file) || len(report.Coverage) != 0 {
			t.Errorf("source %q, counts %q: expected rejection of %s, got %v, %+v", tc.source, tc.counts, file, err, report)
		}
	}
}

func TestCoverageSourceErrors(t *testing.T) {
	t.Parallel()
	const (
		config  = "internal/app/config.go"
		profile = "mode: atomic\n" + moduleImportPrefix + config + ":1.1,2.1 1 1\n"
	)
	for _, source := range []string{"", "//go:build (\n\npackage app", "package app\nfunc broken() {"} {
		dir := t.TempDir()
		writeCoverageFixture(t, dir, "coverage.out", profile)
		if source != "" {
			writeCoverageFixture(t, dir, config, source)
		}
		var report Report
		err := checkCoverage(dir, "coverage.out", []string{config}, &report)
		if err == nil || !strings.Contains(err.Error(), config) {
			t.Errorf("source %q: expected error naming %s, got %v", source, config, err)
		}
	}
}

func TestCoverageBuildVariants(t *testing.T) {
	t.Parallel()
	for _, variants := range [][]string{
		{"pages_linux.go", "pages_other.go"},
		{"seed_linux.go", "seed_darwin.go", "seed_other.go"},
	} {
		active := make([]string, 0, len(variants))
		for _, file := range variants {
			required, err := requiresCoverage("../..", pkgFSIO+"/"+file)
			if err != nil {
				t.Fatal(err)
			}
			if required {
				active = append(active, file)
			}
		}
		if len(active) != 1 {
			t.Errorf("expected one active variant of %v, got %v", variants, active)
		}
	}
}

func TestCoverageFloors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const name = "coverage.out"
	files, profile := coverageExceptApp(t, dir)
	floor := coverageFloors()[pkgApp]
	appProfile := func(covered, total uint64) string {
		const app = moduleImportPrefix + "internal/app/app.go:"

		return fmt.Sprintf(app+"1.1,2.1 %d 1\n"+app+"2.1,3.1 %d 0", covered, total-covered)
	}
	below := floor*1000 - 1
	for _, tc := range []struct {
		extra     string
		want      string
		wantCount int
	}{
		{"", "missing statement coverage", 2},
		{appProfile(0, 0), "missing statement coverage", 2},
		{appProfile(floor, 100), "", 0},
		{appProfile(below, 100_000), fmt.Sprintf("%d/100000 statements, floor %d%%", below, floor), 1},
	} {
		writeCoverageFixture(t, dir, name, profile+tc.extra)
		var report Report
		if err := checkCoverage(dir, name, files, &report); err != nil {
			t.Fatal(err)
		}
		if len(report.Diagnostics) != tc.wantCount {
			t.Fatalf("want %d diagnostics, got %v", tc.wantCount, report.Diagnostics)
		}
		if tc.wantCount == 0 {
			if len(report.Coverage) != len(coverageFloors()) {
				t.Fatalf("exact floor: %+v", report)
			}

			continue
		}
		d := report.Diagnostics[tc.wantCount-1]
		if d.Path != pkgApp || !strings.Contains(d.Message, tc.want) {
			t.Errorf("want %q, got %v", tc.want, report.Diagnostics)
		}
	}
}

func TestCoverageRequiresEveryPackage(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	name := filepath.Join(dir, "profile")
	writeCoverageFixture(t, dir, "extra/code.go", "package extra\nfunc run() { return }")
	writeCoverageFixture(t, dir, "new/file.go", "package newpkg")
	writeCoverageFixture(t, dir, "new/second.go", "package newpkg")
	if err := os.WriteFile(name, []byte("mode: atomic\n"+moduleImportPrefix+"extra/code.go:1.1,2.1 1 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var report Report
	if err := checkCoverage(dir, name, []string{"extra/code.go", "new/file.go", "new/second.go"}, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Diagnostics) != len(coverageFloors())+2 {
		t.Fatalf("unexpected package diagnostics: %v", report.Diagnostics)
	}
	for _, d := range report.Diagnostics {
		if (d.Path == "new" || d.Path == "extra") != (d.Message == "missing coverage floor") {
			t.Errorf("unexpected diagnostic: %v", d)
		}
	}
}

func TestCoverageInputBounds(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	name := filepath.Join(dir, "profile")
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(name, maxScannedFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(name, name+".link"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, name, name + ".missing", name + ".link"} {
		if _, err := readCoverageFile(path, "coverage profile"); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
}
