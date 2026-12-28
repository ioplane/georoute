package repoquality

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"text/template"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestSystemdFRRPermissions(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../deploy/systemd/georoute@.service")
	if err != nil {
		t.Fatal(err)
	}
	const caps = "CAP_NET_ADMIN CAP_NET_RAW CAP_CHOWN"
	lines := strings.Split(string(raw), "\n")
	for _, want := range []string{
		"SupplementaryGroups=frr frrvty",
		"CapabilityBoundingSet=" + caps,
		"AmbientCapabilities=" + caps,
		"PrivateTmp=true",
		"ProtectSystem=strict",
		"NoNewPrivileges=true",
		"StateDirectory=georoute",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("missing service setting %q", want)
		}
	}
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
    runs-on: blacksmith-4vcpu-ubuntu-2404
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Test
        run: go test -race ./...
  test-arm64:
    runs-on: blacksmith-4vcpu-ubuntu-2404-arm
    steps:
      - run: go vet ./...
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
	if len(got) != 5 {
		t.Fatalf("expected 5 workflow diagnostics (permissions, runner, floating tag, &&, multiline), got %v", got)
	}
	if got[0].Rule != ruleWorkflowBlacksmithRunner || got[0].Line != 4 {
		t.Fatalf("expected first diagnostic to be %s at line 4, got %+v", ruleWorkflowBlacksmithRunner, got[0])
	}

	for _, badRunner := range []string{
		"", "blacksmith-invalid", "macos-latest", "ubuntu-latest", "ubuntu-24.04",
		"blacksmith-4vcpu-ubuntu-2404-arm64",
	} {
		badRunnerYAML := "name: BadRunner\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: " + badRunner + "\n"
		diags := CheckWorkflowYAML(".github/workflows/runner.yml", badRunnerYAML)
		if len(diags) != 1 || diags[0].Rule != ruleWorkflowBlacksmithRunner || diags[0].Line != 6 {
			t.Fatalf("runner %q: expected 1 %s diagnostic at line 6, got %+v",
				badRunner, ruleWorkflowBlacksmithRunner, diags)
		}
	}

	bypassCases := []struct {
		name      string
		yaml      string
		wantRule  string
		wantLine  int
		wantCount int
	}{
		{
			name:     "double-quoted runs-on key",
			yaml:     "name: Q\npermissions:\n  contents: read\njobs:\n  t:\n    \"runs-on\": ubuntu-latest\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 6,
		},
		{
			name:     "single-quoted runs-on key",
			yaml:     "name: Q\npermissions:\n  contents: read\njobs:\n  t:\n    'runs-on': 'ubuntu-latest'\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 6,
		},
		{
			name:     "hex-escaped runs-on key",
			yaml:     "name: Q\npermissions:\n  contents: read\njobs:\n  t:\n    \"runs\\x2don\": ubuntu-latest\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 6,
		},
		{
			name:     "space before colon runs-on key",
			yaml:     "name: Q\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on : ubuntu-latest\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 6,
		},
		{
			name:     "missing runs-on on job",
			yaml:     "name: Missing\npermissions:\n  contents: read\njobs:\n  t:\n    steps:\n      - run: go test ./...\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 5,
		},
		{
			name:     "inline flow mapping on job",
			yaml:     "name: FlowJob\npermissions:\n  contents: read\njobs:\n  t: { \"runs-on\": ubuntu-latest }\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 5,
		},
		{
			name:     "flow sequence on runs-on",
			yaml:     "name: FlowSeq\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: [ubuntu-latest]\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 6,
		},
		{
			name:     "duplicate runs-on key in job",
			yaml:     "name: Dup\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    \"runs-on\": blacksmith-4vcpu-ubuntu-2404\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 7,
		},
		{
			name:     "quoted uses and run keys",
			yaml:     "name: QuotedStep\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - \"uses\": actions/checkout@v4\n",
			wantRule: ruleWorkflowSHAPin,
			wantLine: 8,
		},
		{
			name:     "inline flow mapping on step",
			yaml:     "name: FlowStep\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - { uses: actions/checkout@v4 }\n",
			wantRule: ruleWorkflowBlockYAML,
			wantLine: 8,
		},
		{
			name:     "yaml tag hiding flow sequence on steps",
			yaml:     "name: TagSeq\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps: !!seq [{uses: actions/checkout@v4}]\n",
			wantRule: ruleWorkflowBlockYAML,
			wantLine: 7,
		},
		{
			name:     "top-level runs-on outside jobs",
			yaml:     "name: TopRunsOn\nruns-on: blacksmith-4vcpu-ubuntu-2404\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 2,
		},
		{
			name:     "nested runs-on inside steps",
			yaml:     "name: StepRunsOn\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - name: x\n        runs-on: blacksmith-4vcpu-ubuntu-2404\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 9,
		},
		{
			name:     "backspace escape in runs-on value",
			yaml:     "name: BadEsc\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: \"\\blacksmith-4vcpu-ubuntu-2404\"\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 6,
		},
		{
			name:      "unsupported escape in runs-on value",
			yaml:      "name: UnknownEsc\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: \"\\zblacksmith-4vcpu-ubuntu-2404\"\n",
			wantRule:  ruleWorkflowBlockYAML,
			wantLine:  6,
			wantCount: 2,
		},
		{
			name:     "multiline plain scalar continuation on run",
			yaml:     "name: FoldRun\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - run: go test ./...\n          && echo pwned\n",
			wantRule: ruleWorkflowBlockYAML,
			wantLine: 9,
		},
		{
			name:     "multiline plain scalar continuation starting with hyphen",
			yaml:     "name: DashFold\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - run: echo first\n          - second; echo third\n",
			wantRule: ruleWorkflowBlockYAML,
			wantLine: 9,
		},
		{
			name:      "signed hex escape in runs-on value",
			yaml:      "name: SignedHex\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: \"\\u+062lacksmith-4vcpu-ubuntu-2404\"\n",
			wantRule:  ruleWorkflowBlockYAML,
			wantLine:  6,
			wantCount: 2,
		},
		{
			name:     "decoded newline inside double-quoted run step",
			yaml:     "name: QuotedLF\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - run: \"echo first\\necho second\"\n",
			wantRule: ruleWorkflowSingleRun,
			wantLine: 8,
		},
		{
			name:     "github expression injection inside run step",
			yaml:     "name: ExprRun\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - run: echo ${{ github.event.head_commit.message }}\n",
			wantRule: ruleWorkflowSingleRun,
			wantLine: 8,
		},
		{
			name:      "bare CR after comment smuggling runner override",
			yaml:      "name: BareCR\npermissions:\n  contents: read\njobs:\n  t:\n    # comment\r    runs-on: ubuntu-latest\n",
			wantRule:  ruleWorkflowBlockYAML,
			wantLine:  1,
			wantCount: 2,
		},
		{
			name:      "NUL byte after comment smuggling runner override",
			yaml:      "name: NulSep\npermissions:\n  contents: read\njobs:\n  t:\n    # comment\x00    runs-on: ubuntu-latest\n",
			wantRule:  ruleWorkflowBlockYAML,
			wantLine:  1,
			wantCount: 2,
		},
		{
			name:      "BOM after comment smuggling runner override",
			yaml:      "name: BomSep\npermissions:\n  contents: read\njobs:\n  t:\n    # comment\ufeff    runs-on: ubuntu-latest\n",
			wantRule:  ruleWorkflowBlockYAML,
			wantLine:  1,
			wantCount: 2,
		},
		{
			name:      "NEL U+0085 after comment smuggling runner override",
			yaml:      "name: NelSep\npermissions:\n  contents: read\njobs:\n  t:\n    # comment\u0085    runs-on: ubuntu-latest\n",
			wantRule:  ruleWorkflowBlockYAML,
			wantLine:  1,
			wantCount: 2,
		},
		{
			name:      "LS U+2028 after comment smuggling runner override",
			yaml:      "name: LsSep\npermissions:\n  contents: read\njobs:\n  t:\n    # comment\u2028    runs-on: ubuntu-latest\n",
			wantRule:  ruleWorkflowBlockYAML,
			wantLine:  1,
			wantCount: 2,
		},
		{
			name:      "PS U+2029 after comment smuggling runner override",
			yaml:      "name: PsSep\npermissions:\n  contents: read\njobs:\n  t:\n    # comment\u2029    runs-on: ubuntu-latest\n",
			wantRule:  ruleWorkflowBlockYAML,
			wantLine:  1,
			wantCount: 2,
		},
		{
			name:     "trailing token after quoted list item",
			yaml:     "name: ListTrail\non:\n  push:\n    tags:\n      - \"v*\" trailing\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n",
			wantRule: ruleWorkflowBlockYAML,
			wantLine: 5,
		},
		{
			name:     "trailing literal NBSP after quoted list item",
			yaml:     "name: ListNBSP\non:\n  push:\n    tags:\n      - \"v*\"\u00a0\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n",
			wantRule: ruleWorkflowBlockYAML,
			wantLine: 5,
		},
		{
			name:     "leading literal NBSP before quoted list item",
			yaml:     "name: LeadListNBSP\non:\n  push:\n    tags:\n      - \u00a0\"v*\"\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n",
			wantRule: ruleWorkflowBlockYAML,
			wantLine: 5,
		},
		{
			name:     "vertical tab control character in local uses target",
			yaml:     "name: VTUses\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - uses: \"./local\\u000baction\"\n",
			wantRule: ruleWorkflowSHAPin,
			wantLine: 8,
		},
		{
			name:     "nbsp whitespace character in local uses target",
			yaml:     "name: NBSPUses\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - uses: \"./local\\u00a0action\"\n",
			wantRule: ruleWorkflowSHAPin,
			wantLine: 8,
		},
		{
			name:     "leading literal NBSP on unquoted local uses target",
			yaml:     "name: LeadNBSPUses\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - uses: \u00a0./local-action\n",
			wantRule: ruleWorkflowSHAPin,
			wantLine: 8,
		},
		{
			name:     "trailing literal NBSP on unquoted local uses target",
			yaml:     "name: TrailNBSPUses\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - uses: ./local-action\u00a0\n",
			wantRule: ruleWorkflowSHAPin,
			wantLine: 8,
		},
		{
			name:     "trailing literal NBSP on unquoted runs-on value",
			yaml:     "name: TrailNBSPRunner\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\u00a0\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 6,
		},
		{
			name:     "leading literal NBSP on unquoted runs-on value",
			yaml:     "name: LeadNBSPRunner\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: \u00a0blacksmith-4vcpu-ubuntu-2404\n",
			wantRule: ruleWorkflowBlacksmithRunner,
			wantLine: 6,
		},
	}
	for _, tc := range bypassCases {
		wantCount := tc.wantCount
		if wantCount == 0 {
			wantCount = 1
		}
		diags := CheckWorkflowYAML(".github/workflows/bypass.yml", tc.yaml)
		if len(diags) != wantCount || diags[0].Rule != tc.wantRule || diags[0].Line != tc.wantLine {
			t.Fatalf("%s: expected %d diagnostic(s) starting with %s at line %d, got %+v",
				tc.name, wantCount, tc.wantRule, tc.wantLine, diags)
		}
		if strings.Contains(tc.name, "after comment smuggling runner override") {
			if diags[1].Rule != ruleWorkflowBlacksmithRunner ||
				diags[1].Line != 7 ||
				!strings.Contains(diags[1].Message, "ubuntu-latest") {
				t.Fatalf("%s: expected second diagnostic to catch smuggled ubuntu-latest at line 7, got %+v", tc.name, diags[1])
			}
		}
	}
}

func TestGoReleaserTemplates(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../.goreleaser.yml")
	if err != nil {
		t.Fatal(err)
	}
	if diags := checkGoReleaserTemplates(string(raw)); len(diags) != 0 {
		t.Fatalf("release configuration rejected: %v", diags)
	}

	var latest int
	for _, tag := range dockerTags(t, string(raw)) {
		tmpl, err := template.New("tag").Option("missingkey=error").Parse(tag)
		if err != nil {
			t.Fatal(err)
		}
		render := func(prerelease string) string {
			var out strings.Builder
			if err := tmpl.Execute(&out, goReleaserFields(prerelease, false)); err != nil {
				t.Fatal(err)
			}

			return out.String()
		}
		stable, rc := render(""), render("rc.1")
		if stable == "latest" {
			latest++
			if rc != "" {
				t.Errorf("latest tag %q rendered %q for a prerelease", tag, rc)
			}
		} else if rc == "latest" {
			t.Errorf("unexpected prerelease latest tag: %q", tag)
		}
	}
	if latest != 1 {
		t.Fatalf("expected one stable latest tag, got %d", latest)
	}
}

func dockerTags(t *testing.T, content string) []string {
	t.Helper()
	var parents []releaseScalar
	var tags []string
	for s, msg := range releaseScalars(content) {
		if msg != "" {
			t.Fatalf("line %d: %s", s.line, msg)
		}
		parents = releasePath(parents, s)
		if s.key == "" && s.list && len(parents) == 2 && parents[0].key == "dockers_v2" && parents[1].key == "tags" {
			tags = append(tags, s.value)
		}
	}

	return tags
}

func TestDockerTagsScope(t *testing.T) {
	t.Parallel()
	config := `tags:
  - latest
dockers_v2:
  - images:
      - latest
    tags:
      - 'v{{ .Version }}'
    labels:
      tags:
        - latest
other:
  tags:
    - latest
`
	if got := dockerTags(t, config); !slices.Equal(got, []string{"v{{ .Version }}"}) {
		t.Fatalf("unexpected Docker tags: %q", got)
	}
	equalIndent := "dockers_v2:\n  - tags:\n    - latest\n    labels:\n    - ignored\n"
	if got := dockerTags(t, equalIndent); !slices.Equal(got, []string{"latest"}) {
		t.Fatalf("unexpected equal-indent Docker tags: %q", got)
	}
}

func TestGoReleaserRejectsInvalidTemplates(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ value, want string }{
		{"{{ .Version }}-{{ .Unknown }}", "Unknown"},
		{`"\u007b\u007b .Unknown }}"`, "Unknown"},
		{`"\x7b\U0000007b .Unknown \x7d\u007d"`, "Unknown"},
		{`'{{ if eq .Arch "arm64" }}{{ .Unknown }}{{ end }}'`, "Unknown"},
		{`'{{ index . "Unknown" }}'`, "index"},
		{`'{{ if false }}{{ call .Version }}{{ end }}'`, "call"},
		{`'{{ if false }}{{ .Version.Bad }}{{ end }}'`, "Bad"},
		{`'{{ if false }}{{ (.Version).Bad }}{{ end }}'`, "Bad"},
		{`'{{ if false }}{{ (.Unknown).Version }}{{ end }}'`, "Unknown"},
		{`'{{ if .Version }}ok{{ else }}{{ $.Unknown }}{{ end }}'`, "Unknown"},
		{`'{{ if false }}{{ $v := (.Unknown | printf "%s") }}{{ end }}'`, "Unknown"},
		{`'{{ if eq .Arch "arm64" }}{{ with .Version }}{{ .ProjectName }}{{ end }}{{ end }}'`, "with and range actions"},
		{`'{{ range .Version }}{{ end }}'`, "with and range actions"},
		{`'{{ if false }}{{ template "other" . }}{{ end }}'`, "template"},
		{`'{{ block "extra" . }}ok{{ end }}'`, "template"},
		{`'{{ define "other" }}{{ .Unknown }}{{ end }}'`, "template"},
		{`'{{ define "release" }}latest{{ end }}'`, "named release templates"},
		{`'{{ define "\x00goreleaser-root" }}latest{{ end }}'`, "named release templates"},
		{`'{{ if .Prerelease }}{{ len .IsSnapshot }}{{ end }}'`, `Prerelease="rc.1"`},
		{`'{{ if not .Prerelease }}{{ len .IsSnapshot }}{{ end }}'`, `Prerelease=""`},
		{`"\q{{ .Version }}"`, "escape"},
		{`"\uD800"`, "Unicode"},
		{`"{{ .Version }}`, "unterminated"},
		{`'{{ .Version }}`, "unterminated"},
		{`'{{ .Version }}' extra`, "trailing"},
		{`"\u007d\u007d"`, "}}"},
		{`"\xZZ"`, "hex"},
		{`["\u007b\u007b .Unknown }}"]`, "unsupported"},
		{`- "\u007b\u007b .Unknown }}"`, "unsupported"},
		{`nested: "\u007b\u007b .Unknown }}"`, "mapping"},
		{`|2`, "header"},
		{"|\n     \n\n  text\n", "leading blank line"},
		{"{{ if .Prerelease }}{{ .OnlyRC }}{{ end }}", "OnlyRC"},
		{"{{ if not .Prerelease }}{{ .OnlyStable }}{{ end }}", "OnlyStable"},
		{"{{ if .Prerelease }}", "unexpected EOF"},
		{"{{ .Version", "unclosed action"},
	} {
		diags := checkGoReleaserTemplates("# {{ .Ignored }}\nname_template: " + tc.value)
		if len(diags) != 1 || diags[0].Rule != ruleGoReleaserTemplate || diags[0].Line != 2 ||
			!strings.Contains(diags[0].Message, tc.want) || strings.ContainsRune(diags[0].Message, '\x00') {
			t.Errorf("%q: expected %q at line 2, got %v", tc.value, tc.want, diags)
		}
	}
}

func TestGoReleaserBuildPathScope(t *testing.T) {
	t.Parallel()
	hooks := "builds:\n  - hooks:\n      pre:\n        - echo {{ .Path }}\n      post:\n        - cmd: echo {{ $.Path }}\n"
	if diags := checkGoReleaserTemplates(hooks); len(diags) != 0 {
		t.Fatalf("valid build hooks rejected: %v", diags)
	}
	for _, config := range []string{
		"dockers_v2:\n  - tags:\n      - '{{ .Path }}'",
		"archives:\n  - name_template: '{{ .Path }}'",
		"before:\n  hooks:\n    - echo {{ .Path }}",
		"    binary: '{{ .Path }}'",
		"      other:\n        - echo {{ .Path }}",
		"  - flags:\n      - '{{ .Path }}'",
	} {
		diags := checkGoReleaserTemplates(hooks + config)
		if len(diags) != 1 || !strings.Contains(diags[0].Message, ".Path") {
			t.Errorf("expected .Path rejection in %q, got %v", config, diags)
		}
	}
}

func TestGoReleaserScalarValues(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ raw, want string }{
		{`- build-freebsd-pkg -arch {{ .Arch }}`, "build-freebsd-pkg -arch {{ .Arch }}"},
		{`name: 'it''s # {{ .Arch }}' # {{ .Ignored }}`, "it's # {{ .Arch }}"},
		{`name: "{{ if eq .Arch \"amd64\" }}\\\n\r\t{{ end }}"`, "{{ if eq .Arch \"amd64\" }}\\\n\r\t{{ end }}"},
		{`name: "\x7b\u007b .Version \U0000007d\x7d"`, "{{ .Version }}"},
		{`- v{{ .Version }}#suffix # {{ .Ignored }}`, "v{{ .Version }}#suffix"},
		{`name: 'defined-{{ .Version }}'`, "defined-{{ .Version }}"},
		{"name: don't skip\t# {{ .Ignored }}", "don't skip"},
		{`name: '{{ $v := $.Version }}{{ $v }}{{ (.).Arch }}'`, "{{ $v := $.Version }}{{ $v }}{{ (.).Arch }}"},
		{"- name: |-\n    # {{ .Version }}\n    next\n", "# {{ .Version }}\nnext"},
		{"name: |\r\n  first\r\n  next\r\n\r\n", "first\nnext\n"},
		{"name: |+\n  first\n\n", "first\n\n"},
		{"name: >-\n  one\n  two\n\n  three\n    four\n  five\n", "one two\nthree\n  four\nfive"},
		{"name: >\n  first\n  next\n\n", "first next\n"},
		{"name: >+\n  first\n  next\n\n", "first next\n\n"},
		{"name: |\n  last", "last"},
		{"name: |-\n    first\n  # {{ .Ignored }}\n", "first"},
		{"name: |-\n  \n  first\n", "\nfirst"},
	} {
		var got []string
		for s, msg := range releaseScalars(tc.raw) {
			if msg != "" {
				t.Fatalf("%q: %s", tc.raw, msg)
			}
			got = append(got, s.value)
		}
		if !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%q: got %q, want %q", tc.raw, got, tc.want)
		}
		if diags := checkGoReleaserTemplates(tc.raw); len(diags) != 0 {
			t.Errorf("%q: valid template rejected: %v", tc.raw, diags)
		}
	}
}

func TestGoReleaserScalarBoundaries(t *testing.T) {
	t.Parallel()
	config := "name: >-\n  valid\n  {{ .Version }}\nnext: |\n\n  heading\n  {{ .Unknown }}\n" +
		`"\u007b\u007b .BadKey }}": "{{ .BadValue }}"`
	diags := checkGoReleaserTemplates(config)
	if len(diags) != 3 || diags[0].Line != 7 || diags[1].Line != 8 || diags[2].Line != 8 {
		t.Fatalf("expected three diagnostics on lines 7, 8, 8, got %v", diags)
	}
	if got := checkGoReleaserTemplates("# comment\rname: '{{ .Unknown }}'"); len(got) != 1 || got[0].Line != 2 {
		t.Fatalf("expected unknown field after CR on line 2, got %v", got)
	}
}

func TestGoReleaserBlockTemplates(t *testing.T) {
	t.Parallel()
	for _, style := range []string{"|", ">", "|-", ">-", "|+", ">+"} {
		config := "tags:\n  - " + style + " # header\n    {{ if .Prerelease }}\n    # {{ .Version }}\n    {{ end }}\n  - stable\n"
		if diags := checkGoReleaserTemplates(config); len(diags) != 0 {
			t.Errorf("%s: valid block rejected: %v", style, diags)
		}
		bad := strings.Replace(config, ".Version", ".Unknown", 1)
		diags := checkGoReleaserTemplates(bad)
		if len(diags) != 1 || diags[0].Line != 4 || !strings.Contains(diags[0].Message, "Unknown") {
			t.Errorf("%s: expected Unknown on line 4, got %v", style, diags)
		}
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
	writeRepoFile("cmd/grctl/main.go", "package main\n\nfunc main() {}\n")
	writeRepoFile(goReleaserPath, "version: 2\ntags:\n  - '{{ if not .Prerelease }}latest{{ end }}'\n")
	writeRepoFile("docs/en/index.md", "# Docs\n\n```text\nok\n```\n")
	writeRepoFile("docs/ru/index.md", "# Документация\n\n```text\nok\n```\n")
	writeRepoFile(".github/workflows/ci.yml", "name: CI\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: blacksmith-4vcpu-ubuntu-2404\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - run: go test ./...\n")
	runGit("add", ".")
	runGit("commit", "-m", "chore: initial clean repository")
	runGit("checkout", "-b", "archive/unmerged")
	runGit("commit", "--allow-empty", "-m", "chore: side branch\n\nCo-Authored-By: Helper <noreply@example.com>")
	runGit("checkout", "main")

	report, err := CheckRepository(context.Background(), Options{
		Root:               dir,
		LinearHistoryBase:  "ROOT",
		CheckGitHistory:    true,
		AllowSyntheticRoot: true,
	})
	if err != nil {
		t.Fatalf("CheckRepository clean fixture failed: %v", err)
	}
	if len(report.Diagnostics) != 0 || report.GoFiles != 2 {
		t.Fatalf("expected 0 diagnostics and 2 Go files, got %+v", report)
	}

	writeRepoFile(goReleaserPath, "version: 2\ntags:\n  - '{{ if not .IsPrerelease }}latest{{ end }}'\n")
	report, err = CheckRepository(t.Context(), Options{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Diagnostics) != 1 || report.Diagnostics[0].Path != goReleaserPath ||
		report.Diagnostics[0].Line != 3 || !strings.Contains(report.Diagnostics[0].Message, "IsPrerelease") {
		t.Fatalf("expected invalid GoReleaser tag diagnostic, got %+v", report.Diagnostics)
	}
	writeRepoFile(goReleaserPath, "version: 2\n")

	// Introduce a deliberate violation and prove the gate rejects it.
	writeRepoFile("docs/en/index.md", "# Broken\n\n```\nuntagged\n```\n")
	report, err = CheckRepository(context.Background(), Options{
		Root:               dir,
		LinearHistoryBase:  "ROOT",
		CheckGitHistory:    true,
		AllowSyntheticRoot: true,
	})
	if err != nil {
		t.Fatalf("CheckRepository invalid fixture error: %v", err)
	}
	if len(report.Diagnostics) == 0 {
		t.Fatal("quality gate accepted deliberately invalid fixture")
	}

	// Restore valid docs and prove NUL, invalid UTF-8, and oversize YAML files fail CheckRepository.
	writeRepoFile("docs/en/index.md", "# Docs\n\n```text\nok\n```\n")
	for _, badRaw := range []struct {
		name    string
		payload string
	}{
		{name: "NUL byte", payload: "name: CI\x00\njobs:\n  t:\n    runs-on: ubuntu-latest\n"},
		{name: "invalid UTF-8", payload: "name: CI\xff\njobs:\n  t:\n    runs-on: ubuntu-latest\n"},
		{name: "oversize >8MiB", payload: strings.Repeat("#", maxScannedFileBytes+1)},
	} {
		writeRepoFile(".github/workflows/ci.yml", badRaw.payload)
		writeRepoFile(goReleaserPath, badRaw.payload)
		badReport, badErr := CheckRepository(context.Background(), Options{
			Root:               dir,
			LinearHistoryBase:  "ROOT",
			CheckGitHistory:    true,
			AllowSyntheticRoot: true,
		})
		if badErr != nil {
			t.Fatalf("CheckRepository %s workflow error: %v", badRaw.name, badErr)
		}
		if len(badReport.Diagnostics) != 2 || badReport.Diagnostics[0].Rule != ruleWorkflowBlockYAML ||
			badReport.Diagnostics[1].Rule != ruleGoReleaserTemplate {
			t.Fatalf("%s: expected workflow and GoReleaser diagnostics, got %+v",
				badRaw.name, badReport.Diagnostics)
		}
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

	const importClient = "package controlplane\nimport _ \"github.com/ioplane/georoute/internal/controlplane/client\"\n"
	writeGo("internal/controlplane/api_test.go", importClient)
	cleanFiles := []string{"cmd/georoute/main.go", "internal/cover/cover.go", "internal/app/app.go", "internal/controlplane/api_test.go"}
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

	writeGo("internal/controlplane/api.go", importClient)
	badFiles := slices.Concat(cleanFiles, []string{
		"internal/controlplane/api.go",
		"internal/cover/bad_io.go",
		"internal/ripe/bad_edge.go",
		"internal/extras/bad_pkg.go",
	})
	diags, err = CheckGoArchitecture(dir, badFiles)
	if err != nil {
		t.Fatalf("CheckGoArchitecture error: %v", err)
	}
	if len(diags) != 4 {
		t.Fatalf("expected 4 architecture diagnostics, got %d: %v", len(diags), diags)
	}
}
