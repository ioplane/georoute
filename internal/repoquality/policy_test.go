package repoquality

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func mustHexString(t *testing.T, hexBytes string) string {
	t.Helper()
	b, err := hex.DecodeString(hexBytes)
	if err != nil {
		t.Fatalf("DecodeString(%q): %v", hexBytes, err)
	}

	return string(b)
}

func TestCheckTrackedPathsRejectsInvalidAndAcceptsClean(t *testing.T) {
	t.Parallel()

	clean := []string{
		"AGENTS.md",
		"README.md",
		"cmd/georoute/main.go",
		"internal/cover/cover.go",
		"docs/en/index.md",
		"docs/ru/index.md",
		".github/workflows/ci.yml",
	}
	if got := CheckTrackedPaths(clean); len(got) != 0 {
		t.Fatalf("clean paths produced unexpected diagnostics: %v", got)
	}

	// Construct forbidden paths from hex so test sources stay free of banned tokens.
	beadsDir := mustHexString(t, "2e6265616473")                // .beads
	aiDir := mustHexString(t, "2e636c61756465")                 // .<ai-dir>
	aiMarkdown := mustHexString(t, "434c415544452e6d64")        // <AI>.md
	cursorRules := mustHexString(t, "2e637572736f7272756c6573") // .cursorrules

	invalid := []string{
		"main.go",
		"internal/utils/strings.go",
		"internal/common/types.go",
		"internal/controllers/http.go",
		"scripts/deploy.sh",
		".gitlab-ci.yml",
		beadsDir + "/issues.jsonl",
		aiDir + "/settings.json",
		aiMarkdown,
		cursorRules,
		"AGENTS.local.md",
	}
	for _, p := range invalid {
		if got := CheckTrackedPaths([]string{p}); len(got) == 0 {
			t.Errorf("expected path %q to be rejected, got 0 diagnostics", p)
		}
	}
}

func TestCheckTextContentRejectsAttributionAIMentionsAndLeaks(t *testing.T) {
	t.Parallel()

	cleanText := "Author: Pavel Lavrukhin <46395539+dantte-lp@users.noreply.github.com>\n" +
		"network 192.0.2.0/24 route-map MARK-RU-EXIT\n"
	if got := CheckTextContent("clean.txt", cleanText); len(got) != 0 {
		t.Fatalf("clean text produced diagnostics: %v", got)
	}

	aiToken := mustHexString(t, "636c61756465")                          // forbidden AI token
	codexToken := mustHexString(t, "636f646578")                         // forbidden AI token
	privDomain := mustHexString(t, "6769746c61622e696e667261342e646576") // private GitLab host
	legacyEmail := mustHexString(t, "61646d696e406c617672756b68696e2e6e6574")
	legacyName := mustHexString(t, "416c6578616e646572204c617672756b68696e")
	leakedIP := mustHexString(t, "39342e3133392e3235302e3235")

	badCases := []string{
		"Co-Authored-By: Helper <noreply@example.com>",
		"Updated docs for " + aiToken + " workflow",
		"Branch " + codexToken + "/feature",
		"Source: https://" + privDomain + "/app/georoute",
		"Maintainer: " + legacyName + " <" + legacyEmail + ">",
		"ssh admin@" + leakedIP,
	}
	for _, sample := range badCases {
		if got := CheckTextContent("sample.txt", sample); len(got) == 0 {
			t.Errorf("expected rejection for %q, got 0 diagnostics", sample)
		}
	}

	maintEmail := mustHexString(t, "61646d696e40696e667261342e646576")
	gitActorHeader := "Author: Pavel Lavrukhin <" + maintEmail + ">\nCommitter: Pavel Lavrukhin <" + maintEmail + ">\n"
	if got := CheckTextContent("git-history", gitActorHeader); len(got) != 0 {
		t.Fatalf("authorized maintainer git-history header rejected: %v", got)
	}
	if got := CheckTextContent("README.md", gitActorHeader); len(got) == 0 {
		t.Fatal("expected internal domain leak rejection outside git-history actor header")
	}
	if got := CheckTextContent("git-history", "Author: "+legacyName+" <"+legacyEmail+">\n"); len(got) == 0 {
		t.Fatal("expected legacy identity rejection in git-history")
	}
}

func TestCheckMarkdownAndBilingualParity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "docs", "en"), 0o750); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(dir, "docs", "en", "target.md")
	if err := os.WriteFile(targetFile, []byte("# Target\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	validMD := "# Overview\n\nSee [target](target.md).\n\n```go\npackage main\n```\n"
	if got := CheckMarkdown(dir, "docs/en/index.md", validMD); len(got) != 0 {
		t.Fatalf("valid markdown rejected: %v", got)
	}

	untaggedAndBroken := "# Bad\n\nSee [missing](missing.md).\n\n```\nuntagged\n```\n"
	got := CheckMarkdown(dir, "docs/en/index.md", untaggedAndBroken)
	if len(got) != 2 {
		t.Fatalf("expected 2 diagnostics (broken link + untagged fence), got %v", got)
	}

	parityFail := CheckBilingualDocParity([]string{"docs/en/index.md", "docs/en/only-en.md", "docs/ru/index.md"})
	if len(parityFail) != 1 || parityFail[0].Rule != ruleBilingualDocParity {
		t.Fatalf("expected 1 bilingual-doc-parity failure, got %v", parityFail)
	}
	parityOK := CheckBilingualDocParity([]string{"docs/en/index.md", "docs/ru/index.md"})
	if len(parityOK) != 0 {
		t.Fatalf("expected 0 parity diagnostics, got %v", parityOK)
	}
}

func TestCheckWorkflowYAML(t *testing.T) {
	t.Parallel()

	valid := `name: CI
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Test
        run: go test -race ./...
`
	if got := CheckWorkflowYAML(".github/workflows/ci.yml", valid); len(got) != 0 {
		t.Fatalf("valid workflow rejected: %v", got)
	}

	invalid := `name: Bad
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: go vet ./... && go test ./...
      - run: |
          echo multi
`
	got := CheckWorkflowYAML(".github/workflows/bad.yml", invalid)
	if len(got) != 4 {
		t.Fatalf("expected 4 workflow diagnostics (permissions, floating tag, &&, multiline), got %v", got)
	}
}

func TestCheckRepositoryEndToEndGate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Pavel Lavrukhin",
			"GIT_AUTHOR_EMAIL=46395539+dantte-lp@users.noreply.github.com",
			"GIT_COMMITTER_NAME=Pavel Lavrukhin",
			"GIT_COMMITTER_EMAIL=46395539+dantte-lp@users.noreply.github.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, out)
		}
	}

	runGit("init", "-b", "main")
	writeRepoFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeRepoFile("go.mod", "module github.com/ioplane/georoute\n\ngo 1.27.5\n")
	writeRepoFile("cmd/georoute/main.go", "package main\n\nfunc main() {}\n")
	writeRepoFile("docs/en/index.md", "# Docs\n\n```text\nok\n```\n")
	writeRepoFile("docs/ru/index.md", "# Документация\n\n```text\nok\n```\n")
	writeRepoFile(".github/workflows/ci.yml", "name: CI\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - run: go test ./...\n")
	runGit("add", ".")
	runGit("commit", "-m", "chore: initial clean repository")
	runGit("checkout", "-b", "archive/unmerged")
	runGit("commit", "--allow-empty", "-m", "chore: side branch\n\nCo-Authored-By: Helper <noreply@example.com>")
	runGit("checkout", "main")

	report, err := CheckRepository(context.Background(), Options{
		Root:            dir,
		CheckGitHistory: true,
	})
	if err != nil {
		t.Fatalf("CheckRepository clean fixture failed: %v", err)
	}
	if len(report.Diagnostics) != 0 || report.GoFiles != 1 {
		t.Fatalf("expected 0 diagnostics and 1 Go file, got %+v", report)
	}

	// Introduce a deliberate violation and prove the gate rejects it.
	writeRepoFile("docs/en/index.md", "# Broken\n\n```\nuntagged\n```\n")
	report, err = CheckRepository(context.Background(), Options{
		Root:            dir,
		CheckGitHistory: true,
	})
	if err != nil {
		t.Fatalf("CheckRepository invalid fixture error: %v", err)
	}
	if len(report.Diagnostics) == 0 {
		t.Fatal("quality gate accepted deliberately invalid fixture")
	}
}

func TestCheckGoArchitectureBoundariesAndDomainPurity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeGo := func(rel, src string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeGo("cmd/georoute/main.go", "package main\nimport _ \"github.com/ioplane/georoute/internal/app\"\nfunc main() {}\n")
	writeGo("internal/cover/cover.go", "package cover\nfunc X() {}\n")
	writeGo("internal/app/app.go", "package app\nimport _ \"github.com/ioplane/georoute/internal/cover\"\nfunc Run() {}\n")

	cleanFiles := []string{"cmd/georoute/main.go", "internal/cover/cover.go", "internal/app/app.go"}
	diags, err := CheckGoArchitecture(dir, cleanFiles)
	if err != nil || len(diags) != 0 {
		t.Fatalf("valid architecture rejected: diags=%v err=%v", diags, err)
	}

	// 1. Pure domain importing net/http must fail architecture-domain-purity.
	writeGo("internal/cover/bad_io.go", "package cover\nimport _ \"net/http\"\n")
	// 2. Source slice importing Target slice must fail architecture-import-boundary.
	writeGo("internal/ripe/bad_edge.go", "package ripe\nimport _ \"github.com/ioplane/georoute/internal/frr\"\n")
	// 3. Generic package name declaration must fail no-generic-package-name.
	writeGo("internal/extras/bad_pkg.go", "package utils\n")

	badFiles := slices.Concat(cleanFiles, []string{
		"internal/cover/bad_io.go",
		"internal/ripe/bad_edge.go",
		"internal/extras/bad_pkg.go",
	})
	diags, err = CheckGoArchitecture(dir, badFiles)
	if err != nil {
		t.Fatalf("CheckGoArchitecture error: %v", err)
	}
	if len(diags) != 3 {
		t.Fatalf("expected 3 architecture diagnostics, got %d: %v", len(diags), diags)
	}
}
