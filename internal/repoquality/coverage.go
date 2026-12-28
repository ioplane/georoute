package repoquality

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const (
	coverageRule = "package-coverage"
	percentScale = 100
)

var (
	errCoverage = errors.New("invalid atomic coverage profile")
	coverLine   = regexp.MustCompile(
		`^([^:[:space:]]+\.go):([1-9][0-9]*\.[1-9][0-9]*,[1-9][0-9]*\.[1-9][0-9]*) ([0-9]+) ([0-9]+)$`,
	)
)

func coverageFloors() map[string]uint64 {
	return map[string]uint64{
		pkgCmdCIMetadata:      70,
		pkgCmdGrctl:           73,
		pkgGrctl:              85,
		pkgControlPlaneClient: 85,
		pkgCmdGeoroute:        73,
		pkgCmdRepoQuality:     92,
		pkgAPIGen:             0, // Generated bindings still require a coverage profile.
		pkgControlPlane:       88,
		pkgControlPlaneAuth:   90,
		pkgApp:                88,
		pkgBGPTools:           81,
		pkgCover:              83,
		pkgExtras:             76,
		pkgFRR:                88,
		pkgFSIO:               65,
		pkgGoBGP:              90,
		pkgOcserv:             90,
		pkgIOSXE:              80,
		pkgIPIntel:            87,
		pkgManifest:           82,
		pkgProvenance:         88,
		pkgProviders:          82,
		pkgRepoQuality:        85,
		pkgRIPE:               79,
		pkgSourceHTTP:         73,
		pkgTelemetry:          85,
	}
}

type statementCounts struct {
	covered uint64
	total   uint64
}

func readCoverageFile(name, kind string) ([]byte, error) {
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", kind, err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			return // fail-silent-ok: best-effort close of the read-only file
		}
	}()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", kind, err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxScannedFileBytes {
		return nil, fmt.Errorf("%w: expected regular %s up to %d bytes", errCoverage, kind, maxScannedFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxScannedFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", kind, err)
	}
	if int64(len(data)) != info.Size() {
		return nil, fmt.Errorf("%w: %s size changed during read", errCoverage, kind)
	}

	return data, nil
}

func parseCoverage(profile string, active map[string]bool) (map[string]statementCounts, error) {
	header, body, ok := strings.Cut(profile, "\n")
	if !ok || header != "mode: atomic" || body == "" {
		return nil, fmt.Errorf("%w: expected mode: atomic and coverage blocks", errCoverage)
	}

	totals := make(map[string]statementCounts)
	seen := make(map[string]bool)
	line := 1
	for row := range strings.SplitSeq(strings.TrimSuffix(body, "\n"), "\n") {
		line++
		fields := coverLine.FindStringSubmatch(row)
		if fields == nil || !validCoverageRange(fields[2]) {
			return nil, fmt.Errorf("%w: malformed block at line %d", errCoverage, line)
		}
		file, local := strings.CutPrefix(fields[1], moduleImportPrefix)
		block := file + ":" + fields[2]
		if !local || !fs.ValidPath(file) || strings.HasSuffix(file, "_test.go") || seen[block] {
			return nil, fmt.Errorf("%w: unexpected or repeated block at line %d", errCoverage, line)
		}
		if !active[file] {
			return nil, fmt.Errorf("%w: unexpected coverage file %q at line %d", errCoverage, file, line)
		}
		seen[block] = true
		counts := totals[file]
		if err := counts.add(fields[3], fields[4]); err != nil {
			return nil, fmt.Errorf("coverage line %d: %w", line, err)
		}
		totals[file] = counts
	}

	return totals, nil
}

func validCoverageRange(span string) bool {
	const base, width = 10, 32
	var positions [4]uint64
	parts := strings.FieldsFunc(span, func(r rune) bool { return r == '.' || r == ',' })
	if len(parts) != len(positions) {
		return false
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, base, width)
		if err != nil || n == 0 {
			return false
		}
		positions[i] = n
	}

	return positions[0] < positions[2] || (positions[0] == positions[2] && positions[1] <= positions[3])
}

func (c *statementCounts) add(statements, executions string) error {
	const (
		base       = 10
		countWidth = 32
	)
	// The file size bound and 32-bit block counts keep both percentage products within uint64.
	n, err := strconv.ParseUint(statements, base, countWidth)
	if err != nil {
		return fmt.Errorf("statement count: %w", err)
	}
	hits, err := strconv.ParseUint(executions, base, countWidth)
	if err != nil {
		return fmt.Errorf("execution count: %w", err)
	}
	c.total += n
	if hits != 0 {
		c.covered += n
	}

	return nil
}

func requiresCoverage(root, file string) (bool, error) {
	name := filepath.Join(root, filepath.FromSlash(file))
	data, err := readCoverageFile(name, "Go source")
	if err != nil {
		return false, fmt.Errorf("check %s: %w", file, err)
	}

	// Check build constraints and parse the same bounded input without reopening the file.
	buildCtx := build.Default
	buildCtx.OpenFile = func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	match, err := buildCtx.MatchFile(filepath.Dir(name), filepath.Base(name))
	if err != nil {
		return false, fmt.Errorf("match build constraints for %s: %w", file, err)
	}
	if !match {
		return false, nil
	}
	parsed, err := parser.ParseFile(token.NewFileSet(), file, data, parser.SkipObjectResolution)
	if err != nil {
		return false, fmt.Errorf("parse Go source %s: %w", file, err)
	}

	var found bool
	ast.Inspect(parsed, func(node ast.Node) bool {
		if found {
			return false
		}
		switch fn := node.(type) {
		case *ast.FuncDecl:
			found = fn.Name.Name != "_" && fn.Body != nil && len(fn.Body.List) > 0

			return false
		case *ast.FuncLit:
			found = len(fn.Body.List) > 0
		}

		return !found
	})

	return found, nil
}

func checkCoverage(root, name string, files []string, report *Report) error {
	if !filepath.IsAbs(name) {
		name = filepath.Join(root, name)
	}
	data, err := readCoverageFile(name, "coverage profile")
	if err != nil {
		return err
	}
	active := make(map[string]bool)
	totals := make(map[string]statementCounts)
	for _, file := range files {
		if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			continue
		}
		// Every production package needs a floor, even if this build has no statements in it.
		totals[path.Dir(file)] = statementCounts{}
		required, checkErr := requiresCoverage(root, file)
		if checkErr != nil {
			return checkErr
		}
		if required {
			active[file] = true
		}
	}
	byFile, err := parseCoverage(string(data), active)
	if err != nil {
		return err
	}

	for _, file := range slices.Sorted(maps.Keys(active)) {
		counts := byFile[file]
		if counts.total == 0 {
			report.Diagnostics = append(report.Diagnostics, Diagnostic{
				Path: file, Line: 1, Rule: coverageRule, Message: "missing statement coverage",
			})

			continue
		}
		pkg := path.Dir(file)
		sum := totals[pkg]
		sum.covered += counts.covered
		sum.total += counts.total
		totals[pkg] = sum
	}
	reportCoverage(totals, report)

	return nil
}

func reportCoverage(totals map[string]statementCounts, report *Report) {
	floors := coverageFloors()
	for pkg := range totals {
		if _, ok := floors[pkg]; !ok {
			report.Diagnostics = append(report.Diagnostics, Diagnostic{
				Path: pkg, Line: 1, Rule: coverageRule, Message: "missing coverage floor",
			})
		}
	}
	for _, pkg := range slices.Sorted(maps.Keys(floors)) {
		counts, floor := totals[pkg], floors[pkg]
		if counts.total == 0 {
			report.Diagnostics = append(report.Diagnostics, Diagnostic{
				Path: pkg, Line: 1, Rule: coverageRule, Message: "missing statement coverage",
			})

			continue
		}
		summary := fmt.Sprintf("%s: %.2f%% (%d/%d statements, floor %d%%)", pkg,
			percentScale*float64(counts.covered)/float64(counts.total), counts.covered, counts.total, floor)
		report.Coverage = append(report.Coverage, summary)
		if percentScale*counts.covered < floor*counts.total {
			report.Diagnostics = append(report.Diagnostics, Diagnostic{
				Path: pkg, Line: 1, Rule: coverageRule, Message: summary,
			})
		}
	}
}
