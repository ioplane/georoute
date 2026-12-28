package repoquality

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	pkgCmdGrctl            = "cmd/grctl"
	pkgGrctl               = "internal/grctl"
	pkgControlPlaneClient  = "internal/controlplane/client"
	ruleNoRootGoFile       = "no-root-go-file"
	ruleNoGenericPkgName   = "no-generic-package-name"
	ruleArchImportBoundary = "architecture-import-boundary"
	ruleArchDomainPurity   = "architecture-domain-purity"
	ruleArchImportCycle    = "architecture-import-cycle"

	moduleImportPrefix = "github.com/ioplane/georoute/"

	pkgAPIGen           = "api/gen/georoute/v1"
	pkgControlPlane     = "internal/controlplane"
	pkgControlPlaneAuth = "internal/controlplane/auth"
	pkgCmdCIMetadata    = "cmd/cimetadata"
	pkgCmdGeoroute      = "cmd/georoute"
	pkgCmdRepoQuality   = "cmd/repoquality"
	pkgApp              = "internal/app"
	pkgBGPTools         = "internal/bgptools"
	pkgCover            = "internal/cover"
	pkgExtras           = "internal/extras"
	pkgFRR              = "internal/frr"
	pkgFSIO             = "internal/fsio"
	pkgOcserv           = "internal/ocserv"
	pkgGoBGP            = "internal/gobgp"
	pkgIOSXE            = "internal/iosxe"
	pkgIPIntel          = "internal/ipintel"
	pkgManifest         = "internal/manifest"
	pkgProvenance       = "internal/provenance"
	pkgProviders        = "internal/providers"
	pkgRepoQuality      = "internal/repoquality"
	pkgRIPE             = "internal/ripe"
	pkgSourceHTTP       = "internal/sourcehttp"
	pkgTelemetry        = "internal/telemetry"
)

// allowedInternalImports defines the executable ADR-0003 4-tier dependency DAG:
//   - Tier 0 (Primitives): internal/cover, internal/manifest, internal/provenance, internal/fsio, internal/sourcehttp
//   - Tier 1 (Vertical Slices): internal/telemetry, Sources (extras, ripe, ipintel, providers, bgptools),
//     Targets (frr, gobgp, iosxe, ocserv)
//   - Tier 2 (Composition & Policy): internal/app, internal/repoquality
//   - Tier 3 (Command Entrypoints): cmd/georoute, cmd/repoquality, cmd/cimetadata
func allowedInternalImports() map[string][]string {
	return map[string][]string{
		pkgCmdGrctl:           {pkgGrctl},
		pkgGrctl:              {pkgControlPlaneClient, pkgFSIO, pkgManifest, pkgCover, pkgExtras},
		pkgControlPlaneClient: {pkgAPIGen},
		pkgAPIGen:             {},
		pkgControlPlane:       {pkgAPIGen, pkgControlPlaneAuth, pkgFSIO},
		pkgControlPlaneAuth:   {pkgFSIO, pkgManifest},
		pkgCmdCIMetadata:      {},
		pkgCmdGeoroute:        {pkgApp},
		pkgCmdRepoQuality:     {pkgRepoQuality},
		pkgApp: {
			pkgControlPlane,
			pkgBGPTools,
			pkgCover,
			pkgExtras,
			pkgFRR,
			pkgFSIO,
			pkgGoBGP,
			pkgOcserv,
			pkgIOSXE,
			pkgIPIntel,
			pkgManifest,
			pkgProvenance,
			pkgProviders,
			pkgRIPE,
			pkgSourceHTTP,
			pkgTelemetry,
		},
		pkgBGPTools:    {pkgCover, pkgFSIO, pkgProvenance, pkgProviders},
		pkgCover:       {pkgManifest},
		pkgExtras:      {pkgCover, pkgFSIO},
		pkgFRR:         {pkgCover, pkgFSIO, pkgTelemetry},
		pkgFSIO:        {},
		pkgOcserv:      {pkgCover, pkgExtras, pkgFSIO},
		pkgGoBGP:       {pkgCover, pkgExtras, pkgFSIO},
		pkgIOSXE:       {pkgCover, pkgFSIO},
		pkgIPIntel:     {pkgCover},
		pkgManifest:    {},
		pkgProvenance:  {pkgCover},
		pkgProviders:   {pkgCover, pkgFSIO, pkgIPIntel, pkgProvenance, pkgSourceHTTP},
		pkgRepoQuality: {},
		pkgRIPE:        {pkgCover, pkgFSIO, pkgSourceHTTP},
		pkgSourceHTTP:  {},
		pkgTelemetry:   {pkgFSIO},
	}
}

func isPureDomainPackage(pkgDir string) bool {
	switch pkgDir {
	case pkgCover, pkgManifest, pkgProvenance:
		return true
	default:
		return false
	}
}

func isForbiddenDomainIOImport(imp string) bool {
	switch imp {
	case "net/http", "os", "os/exec", "syscall", "golang.org/x/sys/unix", "golang.org/x/crypto/ssh":
		return true
	default:
		return strings.HasPrefix(imp, "net/http/") || strings.HasPrefix(imp, "golang.org/x/crypto/ssh/")
	}
}

func isForbiddenPackageName(name string) bool {
	switch strings.ToLower(name) {
	case "util", "utils", "common", "misc", "types", "helpers", "shared",
		"controllers", "services", "repositories", "models", "handlers":
		return true
	default:
		return false
	}
}

func checkGoPathRules(clean string) []Diagnostic {
	if strings.ToLower(path.Ext(clean)) != ".go" {
		return nil
	}
	if !strings.Contains(clean, "/") {
		return []Diagnostic{{
			Path:    clean,
			Line:    1,
			Rule:    ruleNoRootGoFile,
			Message: "root-level .go files are forbidden; place entrypoints under cmd/ and vertical slices under internal/",
		}}
	}

	var diags []Diagnostic
	segments := strings.Split(clean, "/")
	for _, seg := range segments[:len(segments)-1] {
		if isForbiddenPackageName(seg) {
			diags = append(diags, Diagnostic{
				Path:    clean,
				Line:    1,
				Rule:    ruleNoGenericPkgName,
				Message: fmt.Sprintf("generic or horizontal-layer package directory %q is forbidden", seg),
			})
		}
	}

	return diags
}

// CheckGoArchitecture parses tracked Go files and enforces ADR-0003 component
// boundaries, pure domain I/O isolation, package naming, and acyclic imports.
func CheckGoArchitecture(root string, trackedFiles []string) ([]Diagnostic, error) {
	manifest := allowedInternalImports()
	graph := make(map[string]map[string]bool)
	fset := token.NewFileSet()
	var diags []Diagnostic

	for _, rel := range trackedFiles {
		if strings.ToLower(path.Ext(rel)) != ".go" || !strings.Contains(rel, "/") {
			continue
		}
		fileDiags, err := inspectGoFileImports(fset, root, rel, manifest, graph)
		if err != nil {
			return nil, err
		}
		diags = append(diags, fileDiags...)
	}

	diags = append(diags, detectImportCycles(graph)...)

	return diags, nil
}

func inspectGoFileImports(
	fset *token.FileSet,
	root, rel string,
	manifest map[string][]string,
	graph map[string]map[string]bool,
) ([]Diagnostic, error) {
	fullPath := filepath.Join(root, filepath.FromSlash(rel))
	parsed, err := parser.ParseFile(fset, fullPath, nil, parser.ImportsOnly)
	if err != nil {
		return nil, fmt.Errorf("parse Go imports %s: %w", rel, err)
	}

	var diags []Diagnostic
	pkgName := strings.TrimSuffix(parsed.Name.Name, "_test")
	if isForbiddenPackageName(pkgName) {
		diags = append(diags, Diagnostic{
			Path:    rel,
			Line:    fset.Position(parsed.Name.Pos()).Line,
			Rule:    ruleNoGenericPkgName,
			Message: fmt.Sprintf("generic or horizontal-layer package name %q is forbidden", parsed.Name.Name),
		})
	}

	pkgDir := path.Dir(rel)
	allowed, declared := manifest[pkgDir]
	if !declared {
		diags = append(diags, Diagnostic{
			Path:    rel,
			Line:    1,
			Rule:    ruleArchImportBoundary,
			Message: fmt.Sprintf("package %q is not registered in the ADR-0003 architecture manifest", pkgDir),
		})

		return diags, nil
	}

	isTestFile := strings.HasSuffix(rel, "_test.go")
	// Server integration tests exercise the operator client over real transports.
	if isTestFile && pkgDir == pkgControlPlane {
		allowed = slices.Concat(allowed, []string{pkgControlPlaneClient})
	}
	for _, spec := range parsed.Imports {
		diags = append(diags, checkSingleImport(fset, rel, pkgDir, spec, allowed, isTestFile, graph)...)
	}

	return diags, nil
}

func checkSingleImport(
	fset *token.FileSet,
	rel, pkgDir string,
	spec *ast.ImportSpec,
	allowed []string,
	isTestFile bool,
	graph map[string]map[string]bool,
) []Diagnostic {
	line := fset.Position(spec.Pos()).Line
	imp, err := strconv.Unquote(spec.Path.Value)
	if err != nil {
		return []Diagnostic{{
			Path:    rel,
			Line:    line,
			Rule:    ruleArchImportBoundary,
			Message: fmt.Sprintf("malformed Go import literal %s: %v", spec.Path.Value, err),
		}}
	}

	var diags []Diagnostic
	if !isTestFile && isPureDomainPackage(pkgDir) && isForbiddenDomainIOImport(imp) {
		diags = append(diags, Diagnostic{
			Path:    rel,
			Line:    line,
			Rule:    ruleArchDomainPurity,
			Message: fmt.Sprintf("pure domain package %q must not import I/O or OS package %q", pkgDir, imp),
		})
	}

	targetPkg, isInternal := strings.CutPrefix(imp, moduleImportPrefix)
	if !isInternal || targetPkg == pkgDir {
		return diags
	}
	if !isTestFile {
		recordInternalEdge(graph, pkgDir, targetPkg)
	}
	if strings.HasPrefix(targetPkg, "cmd/") {
		return append(diags, Diagnostic{
			Path:    rel,
			Line:    line,
			Rule:    ruleArchImportBoundary,
			Message: fmt.Sprintf("package %q must never import command package %q", pkgDir, targetPkg),
		})
	}
	if !slices.Contains(allowed, targetPkg) {
		diags = append(diags, Diagnostic{
			Path:    rel,
			Line:    line,
			Rule:    ruleArchImportBoundary,
			Message: fmt.Sprintf("package %q is forbidden from importing %q by ADR-0003 slice boundaries", pkgDir, targetPkg),
		})
	}

	return diags
}

func recordInternalEdge(graph map[string]map[string]bool, fromPkg, toPkg string) {
	if graph[fromPkg] == nil {
		graph[fromPkg] = make(map[string]bool)
	}
	graph[fromPkg][toPkg] = true
}

func detectImportCycles(graph map[string]map[string]bool) []Diagnostic {
	const (
		stateUnvisited = 0
		stateVisiting  = 1
		stateVisited   = 2
	)
	state := make(map[string]int, len(graph))
	var (
		stack []string
		diags []Diagnostic
	)

	nodes := make([]string, 0, len(graph))
	for node := range graph {
		nodes = append(nodes, node)
	}
	slices.Sort(nodes)

	var visit func(string)
	visit = func(node string) {
		state[node] = stateVisiting
		stack = append(stack, node)

		neighbors := make([]string, 0, len(graph[node]))
		for next := range graph[node] {
			neighbors = append(neighbors, next)
		}
		slices.Sort(neighbors)

		for _, next := range neighbors {
			switch state[next] {
			case stateUnvisited:
				visit(next)
			case stateVisiting:
				idx := slices.Index(stack, next)
				cycle := append(slices.Clone(stack[idx:]), next)
				diags = append(diags, Diagnostic{
					Path:    node,
					Line:    1,
					Rule:    ruleArchImportCycle,
					Message: "internal package import cycle: " + strings.Join(cycle, " -> "),
				})
			case stateVisited:
			}
		}

		stack = stack[:len(stack)-1]
		state[node] = stateVisited
	}

	for _, n := range nodes {
		if state[n] == stateUnvisited {
			visit(n)
		}
	}

	return diags
}
