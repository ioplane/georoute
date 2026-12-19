// Command metadata captures CI artifacts without shell redirection.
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
	"log"
	"os"
	"os/exec"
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

//nolint:tagliatelle // CycloneDX 1.6 defines the bom-ref key.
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

//nolint:tagliatelle // SPDX 2.3 defines the uppercase SPDXID key.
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

//nolint:tagliatelle // SPDX 2.3 defines the uppercase SPDXID key.
type spdxPackage struct {
	SPDXID           string            `json:"SPDXID"`
	Name             string            `json:"name"`
	VersionInfo      string            `json:"versionInfo"`
	DownloadLocation string            `json:"downloadLocation"`
	Checksums        []spdxChecksum    `json:"checksums,omitempty"`
	ExternalRefs     []spdxExternalRef `json:"externalRefs,omitempty"`
	FilesAnalyzed    bool              `json:"filesAnalyzed"`
}

type spdxChecksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

type spdxExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type spdxRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

func main() {
	err := run(os.Args[1:], defaultBinary, os.Getenv("SOURCE_DATE_EPOCH"))
	if err != nil {
		log.Fatal(err)
	}
}

func run(args []string, binary, epochEnv string) error {
	if len(args) != 1 {
		return errUsage
	}
	switch args[0] {
	case "checksum":
		return writeCmdOutput(checksumPath, exec.CommandContext(context.Background(), "sha256sum", binary)) //nolint:gosec // Constant CI binary path in main.
	case "modules":
		return writeCmdOutput(modulesPath, exec.CommandContext(context.Background(), "go", "version", "-m", binary)) //nolint:gosec // Constant CI binary path in main.
	case "sbom-cyclonedx":
		data, err := generateCycloneDX(binary, epochEnv)
		if err != nil {
			return err
		}
		err = os.WriteFile(cyclonedxPath, data, outputFileMode) //nolint:gosec // Constant output path.
		if err != nil {
			return fmt.Errorf("write %s: %w", cyclonedxPath, err)
		}
		return nil
	case "sbom-spdx":
		data, err := generateSPDX(binary, epochEnv)
		if err != nil {
			return err
		}
		err = os.WriteFile(spdxPath, data, outputFileMode) //nolint:gosec // Constant output path.
		if err != nil {
			return fmt.Errorf("write %s: %w", spdxPath, err)
		}
		return nil
	default:
		return fmt.Errorf("%w: %q", errUnknownType, args[0])
	}
}

func writeCmdOutput(path string, cmd *exec.Cmd) error {
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("exec %s: %w", cmd.Path, err)
	}
	err = os.WriteFile(path, data, outputFileMode)
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func parseSourceDateEpoch(raw string) (string, error) {
	if raw == "" {
		return "", errSourceDateEpoch
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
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
	defer func() { _ = f.Close() }() // fail-silent-ok: read-only descriptor
	h := sha256.New()
	_, err = io.Copy(h, f)
	if err != nil {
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
	return mainMod, deps, nil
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
	slices.SortFunc(deps, func(a, b moduleEntry) int {
		if c := cmp.Compare(a.path, b.path); c != 0 {
			return c
		}
		return cmp.Compare(a.version, b.version)
	})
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
	// Derive an RFC 9562 version-5-style UUID from the binary SHA-256 so output is reproducible.
	if len(digestHex) < 32 {
		return "", fmt.Errorf("%w: length %d < 32", errInvalidDigest, len(digestHex))
	}
	b, err := hex.DecodeString(digestHex[:32])
	if err != nil {
		return "", fmt.Errorf("%w: %w", errInvalidDigest, err)
	}
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func spdxPackageID(m moduleEntry) string {
	sum := sha256.Sum256([]byte(m.path + "@" + m.version))
	return "SPDXRef-Package-" + hex.EncodeToString(sum[:6])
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
	bom := cdxBOM{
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
	data, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal cyclonedx: %w", err)
	}
	return append(data, '\n'), nil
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
	doc := spdxDocument{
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
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal spdx: %w", err)
	}
	return append(data, '\n'), nil
}
