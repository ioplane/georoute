package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func testBinaryAndSHA(t *testing.T) (string, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)

	return exe, hex.EncodeToString(sum[:])
}

func TestGenerateCycloneDX(t *testing.T) {
	exe, wantSHA := testBinaryAndSHA(t)
	first, err := generateCycloneDX(exe, "1700000000")
	if err != nil {
		t.Fatal(err)
	}
	second, err := generateCycloneDX(exe, "1700000000")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("CycloneDX output is not deterministic")
	}
	if bytes.Contains(first, []byte("h1:")) {
		t.Fatal("CycloneDX output must not contain Go h1: module checksums")
	}

	var bom cdxBOM
	if err := json.Unmarshal(first, &bom); err != nil {
		t.Fatal(err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" || bom.Version != 1 {
		t.Fatalf("unexpected CycloneDX header: %+v", bom)
	}
	if !strings.HasPrefix(bom.SerialNumber, "urn:uuid:") || len(bom.SerialNumber) != len("urn:uuid:00000000-0000-0000-0000-000000000000") {
		t.Fatalf("invalid serialNumber: %q", bom.SerialNumber)
	}
	if bom.Metadata.Timestamp != "2023-11-14T22:13:20Z" {
		t.Fatalf("unexpected timestamp: %q", bom.Metadata.Timestamp)
	}
	if len(bom.Metadata.Component.Hashes) != 1 || bom.Metadata.Component.Hashes[0].Alg != "SHA-256" || bom.Metadata.Component.Hashes[0].Content != wantSHA {
		t.Fatalf("unexpected component hashes: %+v (want %s)", bom.Metadata.Component.Hashes, wantSHA)
	}
	if !strings.HasPrefix(bom.Metadata.Component.PURL, "pkg:golang/") {
		t.Fatalf("unexpected main purl: %q", bom.Metadata.Component.PURL)
	}
	for _, c := range bom.Components {
		if c.Type != "library" || !strings.HasPrefix(c.PURL, "pkg:golang/") {
			t.Fatalf("unexpected component: %+v", c)
		}
		if len(c.Hashes) != 0 {
			t.Fatalf("dependency component must not carry fabricated hashes: %+v", c)
		}
	}
}

func TestGenerateSPDX(t *testing.T) {
	exe, wantSHA := testBinaryAndSHA(t)
	first, err := generateSPDX(exe, "0")
	if err != nil {
		t.Fatal(err)
	}
	second, err := generateSPDX(exe, "0")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("SPDX output is not deterministic")
	}
	if bytes.Contains(first, []byte("h1:")) {
		t.Fatal("SPDX output must not contain Go h1: module checksums")
	}

	var doc spdxDocument
	if err := json.Unmarshal(first, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SPDXVersion != "SPDX-2.3" || doc.DataLicense != "CC0-1.0" || doc.SPDXID != "SPDXRef-DOCUMENT" {
		t.Fatalf("unexpected SPDX header: %+v", doc)
	}
	if doc.DocumentNamespace != sbomNamespaceBase+wantSHA {
		t.Fatalf("unexpected documentNamespace: %q", doc.DocumentNamespace)
	}
	if doc.CreationInfo.Created != "1970-01-01T00:00:00Z" {
		t.Fatalf("unexpected created timestamp: %q", doc.CreationInfo.Created)
	}
	if len(doc.Packages) == 0 {
		t.Fatal("SPDX packages must not be empty")
	}
	mainPkg := doc.Packages[0]
	if mainPkg.SPDXID != "SPDXRef-Package-georoute" || mainPkg.FilesAnalyzed {
		t.Fatalf("unexpected main package: %+v", mainPkg)
	}
	if len(mainPkg.Checksums) != 1 || mainPkg.Checksums[0].Algorithm != "SHA256" || mainPkg.Checksums[0].ChecksumValue != wantSHA {
		t.Fatalf("unexpected main checksums: %+v (want %s)", mainPkg.Checksums, wantSHA)
	}
	if len(doc.Relationships) != len(doc.Packages) {
		t.Fatalf("expected %d relationships, got %d", len(doc.Packages), len(doc.Relationships))
	}
	if doc.Relationships[0].RelationshipType != "DESCRIBES" || doc.Relationships[0].RelatedSPDXElement != mainPkg.SPDXID {
		t.Fatalf("unexpected root relationship: %+v", doc.Relationships[0])
	}
}

func TestMetadataFailClosed(t *testing.T) {
	exe, _ := testBinaryAndSHA(t)
	for _, badEpoch := range []string{"", "-1", "abc", "253402300800"} {
		if _, err := generateCycloneDX(exe, badEpoch); !errors.Is(err, errSourceDateEpoch) {
			t.Fatalf("cyclonedx epoch %q: got %v, want errSourceDateEpoch", badEpoch, err)
		}
		if _, err := generateSPDX(exe, badEpoch); !errors.Is(err, errSourceDateEpoch) {
			t.Fatalf("spdx epoch %q: got %v, want errSourceDateEpoch", badEpoch, err)
		}
	}

	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := generateCycloneDX(missing, "0"); err == nil {
		t.Fatal("accepted missing binary for cyclonedx")
	}
	if _, err := generateSPDX(missing, "0"); err == nil {
		t.Fatal("accepted missing binary for spdx")
	}

	notGo := filepath.Join(t.TempDir(), "not-a-go-binary")
	if err := os.WriteFile(notGo, []byte("plain text"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := generateCycloneDX(notGo, "0"); err == nil {
		t.Fatal("accepted non-Go binary for cyclonedx")
	}
	if _, err := generateSPDX(notGo, "0"); err == nil {
		t.Fatal("accepted non-Go binary for spdx")
	}

	if err := run(nil, exe, "0"); !errors.Is(err, errUsage) {
		t.Fatalf("nil args: got %v, want errUsage", err)
	}
	if err := run([]string{"unknown"}, exe, "0"); !errors.Is(err, errUnknownType) {
		t.Fatalf("unknown arg: got %v, want errUnknownType", err)
	}
}

func TestNormalizeDepsDeduplicates(t *testing.T) {
	const (
		modA = "example.com/a"
		modB = "example.com/b"
		ver1 = "v1.0.0"
	)
	deps, err := normalizeDeps([]*debug.Module{
		nil,
		{Path: modB, Version: ver1},
		{Path: modA, Version: "v2.0.0", Replace: &debug.Module{Path: modB, Version: ver1}},
		{Path: modB, Version: ver1},
		{Path: modA, Version: ver1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 2 || deps[0].path != modA || deps[1].path != modB {
		t.Fatalf("unexpected deduplicated deps: %+v", deps)
	}
	if _, err := normalizeDeps([]*debug.Module{{Path: "", Version: ver1}}); !errors.Is(err, errBuildInfo) {
		t.Fatalf("empty dep path: got %v, want errBuildInfo", err)
	}
}

func TestDeterministicUUIDValidation(t *testing.T) {
	for _, bad := range []string{"", "0123456789abcdef", strings.Repeat("z", 32)} {
		if _, err := deterministicUUID(bad); !errors.Is(err, errInvalidDigest) {
			t.Fatalf("digest %q: got %v, want errInvalidDigest", bad, err)
		}
	}
	got, err := deterministicUUID(strings.Repeat("ab", 32))
	if err != nil || !strings.HasPrefix(got, "urn:uuid:") {
		t.Fatalf("valid digest: got %q err=%v", got, err)
	}
}

func TestCleanBuildkitdConfigs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	for _, name := range []string{"buildkitd.toml", "docker-container-buildkitd.toml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("[worker.oci]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := cleanBuildkitdConfigs(dir); err != nil {
		t.Fatalf("cleanBuildkitdConfigs failed: %v", err)
	}
	for _, name := range []string{"buildkitd.toml", "docker-container-buildkitd.toml"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, stat err=%v", name, err)
		}
	}
	if err := cleanBuildkitdConfigs(dir); err != nil {
		t.Fatalf("idempotent cleanBuildkitdConfigs failed: %v", err)
	}

	blockedDir := filepath.Join(dir, "buildkitd.toml")
	if err := os.MkdirAll(filepath.Join(blockedDir, "nested"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := cleanBuildkitdConfigs(dir); err == nil {
		t.Fatal("expected error when buildkitd.toml is a non-empty directory")
	}
}
