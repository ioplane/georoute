// Command cimetadata generates reproducible SHA256SUMS, Go module manifests,
// CycloneDX 1.6 SBOMs, and SPDX 2.3 SBOMs for built georoute binaries without
// shell redirection.
package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"time"
)

const (
	appName           = "georoute"
	defaultBinary     = "georoute-linux-amd64"
	checksumPath      = "SHA256SUMS"
	modulesPath       = "modules.txt"
	cyclonedxPath     = "georoute.cdx.json"
	spdxPath          = "georoute.spdx.json"
	sbomToolName      = "georoute-ci-metadata"
	sbomNamespaceBase = "https://github.com/ioplane/georoute/spdx/"
	maxSourceEpoch    = int64(253402300799)
	outputFileMode    = 0o600
	decimalBase       = 10
	int64BitSize      = 64
	uuidHexChars      = 32
	uuidVerIdx        = 6
	uuidVarIdx        = 8
	uuidLowNibbleMask = 0x0f
	uuidVersion5Bits  = 0x50
	uuidVarMask       = 0x3f
	uuidRFC9562Bits   = 0x80
	uuidSeg1End       = 4
	uuidSeg2End       = 6
	uuidSeg3End       = 8
	uuidSeg4End       = 10
	uuidSeg5End       = 16
	spdxIDHashBytes   = 6
)

var (
	errUsage           = errors.New("expected one metadata type")
	errUnknownType     = errors.New("unknown metadata type")
	errSourceDateEpoch = errors.New("invalid or missing SOURCE_DATE_EPOCH")
	errBuildInfo       = errors.New("invalid build info")
	errInvalidDigest   = errors.New("invalid SHA-256 digest")
)

type moduleEntry struct {
	path    string
	version string
}

//nolint:tagliatelle // CycloneDX 1.6 specification defines camelCase keys.
type cdxBOM struct {
	Metadata     cdxMetadata    `json:"metadata"`
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber"`
	Components   []cdxComponent `json:"components"`
	Version      int            `json:"version"`
}

type cdxMetadata struct {
	Timestamp string       `json:"timestamp"`
	Component cdxComponent `json:"component"`
	Tools     cdxTools     `json:"tools"`
}

type cdxTools struct {
	Components []cdxTool `json:"components"`
}

type cdxTool struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

//nolint:tagliatelle // CycloneDX 1.6 specification defines the bom-ref key.
type cdxComponent struct {
	Type    string    `json:"type"`
	BOMRef  string    `json:"bom-ref"`
	Name    string    `json:"name"`
	Version string    `json:"version"`
	PURL    string    `json:"purl"`
	Hashes  []cdxHash `json:"hashes,omitempty"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

//nolint:tagliatelle // SPDX 2.3 specification defines camelCase and SPDXID keys.
type spdxDocument struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      spdxCreationInfo   `json:"creationInfo"`
	Packages          []spdxPackage      `json:"packages"`
	Relationships     []spdxRelationship `json:"relationships"`
}

type spdxCreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

//nolint:tagliatelle // SPDX 2.3 specification defines camelCase and SPDXID keys.
type spdxPackage struct {
	SPDXID           string            `json:"SPDXID"`
	Name             string            `json:"name"`
	VersionInfo      string            `json:"versionInfo"`
	DownloadLocation string            `json:"downloadLocation"`
	Checksums        []spdxChecksum    `json:"checksums,omitempty"`
	ExternalRefs     []spdxExternalRef `json:"externalRefs,omitempty"`
	FilesAnalyzed    bool              `json:"filesAnalyzed"`
}

//nolint:tagliatelle // SPDX 2.3 specification defines camelCase keys.
type spdxChecksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

//nolint:tagliatelle // SPDX 2.3 specification defines camelCase keys.
type spdxExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

//nolint:tagliatelle // SPDX 2.3 specification defines camelCase keys.
type spdxRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

func main() {
	if err := run(os.Args[1:], defaultBinary, os.Getenv("SOURCE_DATE_EPOCH")); err != nil {
		slog.Error("metadata generation failed", slog.String("err", err.Error()))
		os.Exit(1)
	}
}

func run(args []string, binary, epochEnv string) error {
	if len(args) != 1 {
		return errUsage
	}
	ctx := context.Background()
	switch args[0] {
	case "checksum":
		return writeCmdOutput(checksumPath, exec.CommandContext(ctx, "sha256sum", binary))
	case "modules":
		return writeCmdOutput(modulesPath, exec.CommandContext(ctx, "go", "version", "-m", binary))
	case "sbom-cyclonedx":
		data, err := generateCycloneDX(binary, epochEnv)
		if err != nil {
			return err
		}

		return writeAtomicOutput(cyclonedxPath, data)
	case "sbom-spdx":
		data, err := generateSPDX(binary, epochEnv)
		if err != nil {
			return err
		}

		return writeAtomicOutput(spdxPath, data)
	case "clean-buildkitd":
		return cleanBuildkitdConfigs(".")
	case "verify-pending-release-head":
		return verifyPendingReleaseHeadFromEnv(ctx, ".")
	case "verify-main-tip":
		return verifyMainTipFromEnv(ctx, ".")
	case "publish-verified-release":
		return publishVerifiedReleaseFromEnv(ctx, ".")
	case "verify-release-tag":
		return verifyReleaseTagFromEnv(ctx, ".")
	case "verify-recovery-tag":
		return verifyRecoveryTagFromEnv(ctx, ".")
	default:
		return fmt.Errorf("%w: %q", errUnknownType, args[0])
	}
}

func cleanBuildkitdConfigs(dir string) error {
	for _, name := range []string{"buildkitd.toml", "docker-container-buildkitd.toml"} {
		target := filepath.Join(dir, name)
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", target, err)
		}
	}

	return nil
}

func writeCmdOutput(path string, cmd *exec.Cmd) error {
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("exec %s: %w", cmd.Path, err)
	}

	return writeAtomicOutput(path, data)
}

func writeAtomicOutput(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp %s: %w", path, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		closeQuietly(tmp)
		removeQuietly(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()

		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(outputFileMode); err != nil {
		cleanup()

		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()

		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		removeQuietly(tmpName)

		return fmt.Errorf("close %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		removeQuietly(tmpName)

		return fmt.Errorf("rename %s: %w", path, err)
	}

	return nil
}

func closeQuietly(c io.Closer) {
	if err := c.Close(); err != nil {
		return // fail-silent-ok: best-effort cleanup of read-only or failed temp descriptor
	}
}

func removeQuietly(path string) {
	if err := os.Remove(path); err != nil {
		return // fail-silent-ok: best-effort cleanup of failed temp path
	}
}

func parseSourceDateEpoch(raw string) (string, error) {
	if raw == "" {
		return "", errSourceDateEpoch
	}
	seconds, err := strconv.ParseInt(raw, decimalBase, int64BitSize)
	if err != nil || seconds < 0 || seconds > maxSourceEpoch {
		return "", fmt.Errorf("%w: %q", errSourceDateEpoch, raw)
	}

	return time.Unix(seconds, 0).UTC().Format(time.RFC3339), nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer closeQuietly(f)
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

func readBuildModules(binary string) (moduleEntry, []moduleEntry, error) {
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		return moduleEntry{}, nil, fmt.Errorf("read build info %s: %w", binary, err)
	}
	if info.Main.Path == "" {
		return moduleEntry{}, nil, fmt.Errorf("%w: empty main module path", errBuildInfo)
	}
	mainMod := moduleEntry{
		path:    info.Main.Path,
		version: normalizeVersion(info.Main.Version),
	}
	deps, err := normalizeDeps(info.Deps)
	if err != nil {
		return moduleEntry{}, nil, err
	}
	if info.GoVersion != "" {
		deps = append(deps, moduleEntry{path: "stdlib", version: info.GoVersion})
		slices.SortFunc(deps, compareModules)
		deps = slices.Compact(deps)
	}

	return mainMod, deps, nil
}

func compareModules(a, b moduleEntry) int {
	if c := cmp.Compare(a.path, b.path); c != 0 {
		return c
	}

	return cmp.Compare(a.version, b.version)
}

func normalizeDeps(raw []*debug.Module) ([]moduleEntry, error) {
	deps := make([]moduleEntry, 0, len(raw))
	for _, dep := range raw {
		if dep == nil {
			continue
		}
		target := dep
		if dep.Replace != nil {
			target = dep.Replace
		}
		if target.Path == "" {
			return nil, fmt.Errorf("%w: empty dependency module path", errBuildInfo)
		}
		deps = append(deps, moduleEntry{
			path:    target.Path,
			version: normalizeVersion(target.Version),
		})
	}
	slices.SortFunc(deps, compareModules)

	return slices.Compact(deps), nil
}

func normalizeVersion(v string) string {
	if v == "" {
		return "(devel)"
	}

	return v
}

func modulePURL(m moduleEntry) string {
	return "pkg:golang/" + m.path + "@" + m.version
}

func deterministicUUID(digestHex string) (string, error) {
	if len(digestHex) < uuidHexChars {
		return "", fmt.Errorf("%w: length %d < %d", errInvalidDigest, len(digestHex), uuidHexChars)
	}
	b, err := hex.DecodeString(digestHex[:uuidHexChars])
	if err != nil {
		return "", fmt.Errorf("%w: %w", errInvalidDigest, err)
	}
	b[uuidVerIdx] = (b[uuidVerIdx] & uuidLowNibbleMask) | uuidVersion5Bits
	b[uuidVarIdx] = (b[uuidVarIdx] & uuidVarMask) | uuidRFC9562Bits

	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		b[0:uuidSeg1End],
		b[uuidSeg1End:uuidSeg2End],
		b[uuidSeg2End:uuidSeg3End],
		b[uuidSeg3End:uuidSeg4End],
		b[uuidSeg4End:uuidSeg5End]), nil
}

func spdxPackageID(m moduleEntry) string {
	sum := sha256.Sum256([]byte(m.path + "@" + m.version))

	return "SPDXRef-Package-" + hex.EncodeToString(sum[:spdxIDHashBytes])
}

func generateCycloneDX(binary, epochEnv string) ([]byte, error) {
	timestamp, err := parseSourceDateEpoch(epochEnv)
	if err != nil {
		return nil, err
	}
	digest, err := fileSHA256(binary)
	if err != nil {
		return nil, err
	}
	serial, err := deterministicUUID(digest)
	if err != nil {
		return nil, err
	}
	mainMod, deps, err := readBuildModules(binary)
	if err != nil {
		return nil, err
	}
	bom := buildCycloneDXBOM(timestamp, digest, serial, mainMod, deps)
	data, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal cyclonedx: %w", err)
	}

	return append(data, '\n'), nil
}

func buildCycloneDXBOM(timestamp, digest, serial string, mainMod moduleEntry, deps []moduleEntry) cdxBOM {
	mainPURL := modulePURL(mainMod)
	components := make([]cdxComponent, 0, len(deps))
	for _, dep := range deps {
		purl := modulePURL(dep)
		components = append(components, cdxComponent{
			Type:    "library",
			BOMRef:  purl,
			Name:    dep.path,
			Version: dep.version,
			PURL:    purl,
		})
	}

	return cdxBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: serial,
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: timestamp,
			Tools: cdxTools{
				Components: []cdxTool{{Type: "application", Name: sbomToolName}},
			},
			Component: cdxComponent{
				Type:    "application",
				BOMRef:  mainPURL,
				Name:    appName,
				Version: mainMod.version,
				PURL:    mainPURL,
				Hashes:  []cdxHash{{Alg: "SHA-256", Content: digest}},
			},
		},
		Components: components,
	}
}

func generateSPDX(binary, epochEnv string) ([]byte, error) {
	timestamp, err := parseSourceDateEpoch(epochEnv)
	if err != nil {
		return nil, err
	}
	digest, err := fileSHA256(binary)
	if err != nil {
		return nil, err
	}
	mainMod, deps, err := readBuildModules(binary)
	if err != nil {
		return nil, err
	}
	doc := buildSPDXDocument(timestamp, digest, mainMod, deps)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal spdx: %w", err)
	}

	return append(data, '\n'), nil
}

func buildSPDXDocument(timestamp, digest string, mainMod moduleEntry, deps []moduleEntry) spdxDocument {
	const mainSPDXID = "SPDXRef-Package-georoute"
	packages := make([]spdxPackage, 0, len(deps)+1)
	packages = append(packages, spdxPackage{
		SPDXID:           mainSPDXID,
		Name:             appName,
		VersionInfo:      mainMod.version,
		DownloadLocation: "NOASSERTION",
		FilesAnalyzed:    false,
		Checksums:        []spdxChecksum{{Algorithm: "SHA256", ChecksumValue: digest}},
		ExternalRefs: []spdxExternalRef{{
			ReferenceCategory: "PACKAGE-MANAGER",
			ReferenceType:     "purl",
			ReferenceLocator:  modulePURL(mainMod),
		}},
	})
	relationships := make([]spdxRelationship, 0, len(deps)+1)
	relationships = append(relationships, spdxRelationship{
		SPDXElementID:      "SPDXRef-DOCUMENT",
		RelationshipType:   "DESCRIBES",
		RelatedSPDXElement: mainSPDXID,
	})
	for _, dep := range deps {
		pkgID := spdxPackageID(dep)
		packages = append(packages, spdxPackage{
			SPDXID:           pkgID,
			Name:             dep.path,
			VersionInfo:      dep.version,
			DownloadLocation: "NOASSERTION",
			FilesAnalyzed:    false,
			ExternalRefs: []spdxExternalRef{{
				ReferenceCategory: "PACKAGE-MANAGER",
				ReferenceType:     "purl",
				ReferenceLocator:  modulePURL(dep),
			}},
		})
		relationships = append(relationships, spdxRelationship{
			SPDXElementID:      mainSPDXID,
			RelationshipType:   "DEPENDS_ON",
			RelatedSPDXElement: pkgID,
		})
	}

	return spdxDocument{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              appName,
		DocumentNamespace: sbomNamespaceBase + digest,
		CreationInfo: spdxCreationInfo{
			Created:  timestamp,
			Creators: []string{"Tool: " + sbomToolName},
		},
		Packages:      packages,
		Relationships: relationships,
	}
}
