package repoquality

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	ruleNoEmptyGoWorkspace       = "no-empty-go-workspace"
	ruleNoShellScript            = "no-shell-script"
	ruleNoTrackerArtifact        = "no-tracker-artifact"
	ruleNoAIArtifact             = "no-ai-artifact"
	ruleNoAIAttribution          = "no-ai-attribution"
	ruleNoAIMention              = "no-ai-mention"
	ruleNoPrivateLeak            = "no-private-leak"
	ruleNoUntaggedCodeFence      = "no-untagged-code-fence"
	ruleNoBrokenDocLink          = "no-broken-doc-link"
	ruleBilingualDocParity       = "bilingual-doc-parity"
	ruleWorkflowSHAPin           = "workflow-action-sha-pin"
	ruleWorkflowSingleRun        = "workflow-single-command-run"
	ruleWorkflowPermissions      = "workflow-explicit-permissions"
	ruleWorkflowBlacksmithRunner = "workflow-blacksmith-runner"
	ruleWorkflowBlockYAML        = "workflow-block-yaml"

	maxScannedFileBytes = 8 << 20
	minSplitParts       = 2
	ipv6LeakPrefixParts = 3
	ipv4LeakPrefixParts = 4

	sourceGitHistory = "git-history"
	sourceGitRefs    = "git-refs"
)

var (
	errRootNotDirectory = errors.New("repository root is not a directory")
	errNoTrackedFiles   = errors.New("no tracked Git files found")
)

// Diagnostic reports a single policy violation at a 1-indexed line in Path.
type Diagnostic struct {
	Path    string
	Rule    string
	Message string
	Line    int
}

func (d Diagnostic) String() string {
	return fmt.Sprintf("%s:%d: [%s] %s", d.Path, d.Line, d.Rule, d.Message)
}

// Options configures a full repository quality check run.
type Options struct {
	Root               string
	CoverageProfile    string
	PullRequestBody    string
	PullRequestHeadSHA string
	LinearHistoryBase  string
	EqualRefs          []RefPair
	CheckGitHistory    bool
	AllowSyntheticRoot bool
}

// Report summarizes inspected file counts and all blocking diagnostics.
type Report struct {
	Diagnostics  []Diagnostic
	Coverage     []string
	TrackedFiles int
	GoFiles      int
	MarkdownDocs int
	Workflows    int
}

// CheckRepository runs all repository quality gates against Options.Root.
func CheckRepository(ctx context.Context, opts Options) (Report, error) {
	root, err := resolveRoot(opts.Root)
	if err != nil {
		return Report{}, err
	}
	files, err := gitTrackedFiles(ctx, root)
	if err != nil {
		return Report{}, err
	}

	var report Report
	report.TrackedFiles = len(files)
	report.Diagnostics = append(report.Diagnostics, CheckTrackedPaths(files)...)
	report.Diagnostics = append(report.Diagnostics, CheckBilingualDocParity(files)...)
	archDiags, err := CheckGoArchitecture(root, files)
	if err != nil {
		return Report{}, err
	}
	report.Diagnostics = append(report.Diagnostics, archDiags...)

	for _, rel := range files {
		err = inspectTrackedFile(root, rel, &report)
		if err != nil {
			return Report{}, err
		}
	}
	if report.GoFiles == 0 {
		report.Diagnostics = append(report.Diagnostics, Diagnostic{
			Path:    "go.mod",
			Line:    1,
			Rule:    ruleNoEmptyGoWorkspace,
			Message: "Go workspace contains zero tracked .go source files",
		})
	}
	if opts.PullRequestBody != "" {
		report.Diagnostics = append(report.Diagnostics, CheckTextContent("pr-body", opts.PullRequestBody)...)
	}
	if err = checkRepositoryHistory(ctx, root, opts, &report); err != nil {
		return Report{}, err
	}
	if opts.CoverageProfile != "" {
		if err = checkCoverage(root, opts.CoverageProfile, files, &report); err != nil {
			return Report{}, err
		}
	}
	sortDiagnostics(report.Diagnostics)

	return report, nil
}

func checkRepositoryHistory(ctx context.Context, root string, opts Options, report *Report) error {
	if opts.CheckGitHistory {
		histDiags, histErr := checkGitHistory(ctx, root)
		if histErr != nil {
			return histErr
		}
		report.Diagnostics = append(report.Diagnostics, histDiags...)
		linearDiags, linearErr := checkLinearAndSanitizedCommits(ctx, root, opts)
		if linearErr != nil {
			return linearErr
		}
		report.Diagnostics = append(report.Diagnostics, linearDiags...)
	}
	if len(opts.EqualRefs) > 0 {
		refDiags, refErr := CheckEqualRefs(ctx, root, opts.EqualRefs)
		if refErr != nil {
			return refErr
		}
		report.Diagnostics = append(report.Diagnostics, refDiags...)
	}

	return nil
}

func inspectTrackedFile(root, rel string, report *Report) error {
	ext := strings.ToLower(path.Ext(rel))
	if ext == ".go" {
		report.GoFiles++
	}
	isWorkflow := strings.HasPrefix(rel, ".github/workflows/") && (ext == ".yml" || ext == ".yaml")
	if isWorkflow {
		report.Workflows++
	}
	if isBinaryAssetPath(rel) {
		return nil
	}

	fullPath := filepath.Join(root, filepath.FromSlash(rel))
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return fmt.Errorf("read tracked file %s: %w", rel, err)
	}
	if len(raw) > maxScannedFileBytes || bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		if isWorkflow {
			report.Diagnostics = append(report.Diagnostics, Diagnostic{
				Path:    rel,
				Line:    1,
				Rule:    ruleWorkflowBlockYAML,
				Message: "workflow YAML must be valid UTF-8 without NUL bytes and within size bounds",
			})
		}

		return nil
	}
	content := string(raw)
	report.Diagnostics = append(report.Diagnostics, CheckTextContent(rel, content)...)

	if ext == ".md" {
		report.MarkdownDocs++
		report.Diagnostics = append(report.Diagnostics, CheckMarkdown(root, rel, content)...)
	}
	if isWorkflow {
		report.Diagnostics = append(report.Diagnostics, CheckWorkflowYAML(rel, content)...)
	}

	return nil
}

func isBinaryAssetPath(rel string) bool {
	switch strings.ToLower(path.Ext(rel)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".gz", ".zip", ".pdf":
		return true
	default:
		return false
	}
}

func resolveRoot(raw string) (string, error) {
	if raw == "" {
		raw = "."
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("resolve root: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat root: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s: %w", abs, errRootNotDirectory)
	}

	return abs, nil
}

func gitTrackedFiles(ctx context.Context, root string) ([]string, error) {
	cmd := exec.CommandContext(
		ctx,
		"git",
		"-c", "safe.directory=*",
		"-c", "core.fsmonitor=false",
		"ls-files", "-z",
	)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	trimmed := strings.TrimSuffix(string(out), "\x00")
	if trimmed == "" {
		return nil, errNoTrackedFiles
	}
	var files []string
	for item := range strings.SplitSeq(trimmed, "\x00") {
		if item != "" {
			files = append(files, item)
		}
	}
	slices.Sort(files)

	return files, nil
}

func checkGitHistory(ctx context.Context, root string) ([]Diagnostic, error) {
	cmd := exec.CommandContext(
		ctx,
		"git",
		"-c", "safe.directory=*",
		"-c", "core.fsmonitor=false",
		"log", "HEAD", "--tags", "--format=commit %H%nAuthor: %an <%ae>%nCommitter: %cn <%ce>%n%B%n---END---",
	)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git log: %w", err)
	}

	return CheckTextContent(sourceGitHistory, string(out)), nil
}

// CheckTrackedPaths validates repository-relative file paths against forbidden
// shell scripts, local task-tracker artifacts, and AI configuration files.
func CheckTrackedPaths(paths []string) []Diagnostic {
	var diags []Diagnostic
	for _, raw := range paths {
		clean := strings.TrimPrefix(path.Clean(strings.ReplaceAll(raw, "\\", "/")), "./")
		if clean == "" || clean == "." {
			continue
		}
		diags = append(diags, checkSinglePath(clean)...)
	}

	return diags
}

func checkSinglePath(clean string) []Diagnostic {
	segments := strings.Split(clean, "/")
	base := segments[len(segments)-1]
	lowerBase := strings.ToLower(base)
	ext := strings.ToLower(path.Ext(base))

	if ext == ".sh" || ext == ".bash" {
		return []Diagnostic{{
			Path:    clean,
			Line:    1,
			Rule:    ruleNoShellScript,
			Message: "shell script files are forbidden; use Go tooling instead",
		}}
	}
	if clean == ".gitlab-ci.yml" {
		return []Diagnostic{{
			Path:    clean,
			Line:    1,
			Rule:    ruleNoPrivateLeak,
			Message: "internal CI pipeline file must not be tracked in the public repository",
		}}
	}
	for _, seg := range segments[:len(segments)-1] {
		segDigest := sha256Hex(strings.ToLower(seg))
		if isForbiddenTrackerDirDigest(segDigest) {
			return []Diagnostic{{
				Path:    clean,
				Line:    1,
				Rule:    ruleNoTrackerArtifact,
				Message: "local tracker or agent state directory must not be tracked",
			}}
		}
		if isForbiddenAIDirDigest(segDigest) {
			return []Diagnostic{{
				Path:    clean,
				Line:    1,
				Rule:    ruleNoAIArtifact,
				Message: "agent tool directory must not be tracked",
			}}
		}
	}
	if hasForbiddenArtifactBase(lowerBase) {
		return []Diagnostic{{
			Path:    clean,
			Line:    1,
			Rule:    ruleNoAIArtifact,
			Message: "forbidden agent or local tracker file must not be tracked",
		}}
	}

	return checkGoPathRules(clean)
}

func hasForbiddenArtifactBase(lowerBase string) bool {
	baseDigest := sha256Hex(lowerBase)
	if isForbiddenTrackerDirDigest(baseDigest) ||
		isForbiddenAIDirDigest(baseDigest) ||
		isForbiddenAIFileDigest(baseDigest) {
		return true
	}
	for _, suffix := range []string{
		".gate.lock", ".local.md", ".mdc",
		".prompt.yml", ".prompt.yaml", ".prompt.json",
		".agent.yml", ".agent.yaml", ".agent.json",
	} {
		if strings.HasSuffix(lowerBase, suffix) || strings.Contains(lowerBase, ".gate.lock.") {
			return true
		}
	}

	return false
}

// CheckTextContent scans text line-by-line for AI attribution trailers,
// forbidden AI tool mentions, and leaked internal domains, identities, or IPs.
func CheckTextContent(sourcePath, text string) []Diagnostic {
	var diags []Diagnostic
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for idx, line := range lines {
		lineNo := idx + 1
		lower := strings.ToLower(line)
		if hasAttributionHeader(lower) {
			diags = append(diags, Diagnostic{
				Path:    sourcePath,
				Line:    lineNo,
				Rule:    ruleNoAIAttribution,
				Message: "forbidden attribution trailer or generator notice",
			})
		}
		if hasForbiddenAIMention(lower) {
			diags = append(diags, Diagnostic{
				Path:    sourcePath,
				Line:    lineNo,
				Rule:    ruleNoAIMention,
				Message: "forbidden AI assistant or tool mention",
			})
		}
		if !isAuthorizedGitActorLine(sourcePath, lower) && hasForbiddenPrivateLeak(lower) {
			diags = append(diags, Diagnostic{
				Path:    sourcePath,
				Line:    lineNo,
				Rule:    ruleNoPrivateLeak,
				Message: "forbidden internal hostname, legacy identity, or non-RFC5737 private IP/ASN leak",
			})
		}
	}

	return diags
}

func isAuthorizedGitActorLine(sourcePath, lowerLine string) bool {
	if sourcePath != sourceGitHistory {
		return false
	}
	const authorizedMaintainerHex = "706176656c206c617672756b68696e203c61646d696e40696e667261342e6465763e"
	for _, prefix := range []string{"author: ", "committer: "} {
		if actor, ok := strings.CutPrefix(lowerLine, prefix); ok {
			return hex.EncodeToString([]byte(strings.TrimSpace(actor))) == authorizedMaintainerHex
		}
	}

	return false
}

func hasAttributionHeader(lowerLine string) bool {
	trimmed := strings.TrimSpace(lowerLine)
	for _, prefix := range []string{"co-authored-by:", "assisted-by:"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	for _, phrase := range []string{"generated with ", "generated by "} {
		if _, rest, ok := strings.Cut(trimmed, phrase); ok && hasForbiddenAIMention(rest) {
			return true
		}
	}

	return false
}

func hasForbiddenAIMention(lowerLine string) bool {
	for _, tok := range extractWordTokens(lowerLine) {
		if isForbiddenAITokenDigest(sha256Hex(tok)) {
			return true
		}
	}

	return false
}

func hasForbiddenPrivateLeak(lowerLine string) bool {
	words := extractWordTokens(lowerLine)
	for i, w := range words {
		if isForbiddenPrivateLeakDigest(sha256Hex(w)) {
			return true
		}
		if i+1 < len(words) && isForbiddenPrivateLeakDigest(sha256Hex(w+" "+words[i+1])) {
			return true
		}
	}
	for _, candidate := range extractStructuredCandidates(lowerLine) {
		if isForbiddenPrivateLeakDigest(sha256Hex(candidate)) {
			return true
		}
	}

	return false
}

func extractWordTokens(lower string) []string {
	var tokens []string
	start := -1
	for i := range len(lower) {
		ch := lower[i]
		isTokenChar := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'
		if isTokenChar {
			if start < 0 {
				start = i
			}

			continue
		}
		if start >= 0 {
			tok := strings.Trim(lower[start:i], "-")
			if tok != "" {
				tokens = append(tokens, tok)
			}
			start = -1
		}
	}
	if start >= 0 {
		tok := strings.Trim(lower[start:], "-")
		if tok != "" {
			tokens = append(tokens, tok)
		}
	}

	return tokens
}

func extractStructuredCandidates(lower string) []string {
	var out []string
	fields := strings.FieldsFunc(lower, func(r rune) bool {
		return !isStructuredTokenRune(r)
	})
	for _, field := range fields {
		trimmed := strings.Trim(field, ".:/-")
		if trimmed == "" {
			continue
		}
		out = append(out, trimmed)
		out = append(out, domainAndAddressFragments(trimmed)...)
	}

	return out
}

func isStructuredTokenRune(r rune) bool {
	if r >= 'a' && r <= 'z' {
		return true
	}
	if r >= '0' && r <= '9' {
		return true
	}

	return r == '.' || r == ':' || r == '-' || r == '/'
}

func domainAndAddressFragments(token string) []string {
	var frags []string
	slashParts := strings.Split(token, "/")
	if len(slashParts) >= minSplitParts {
		for i := range len(slashParts) - 1 {
			if slashParts[i] != "" && slashParts[i+1] != "" {
				frags = append(frags, slashParts[i]+"/"+slashParts[i+1])
			}
		}
	}
	for _, segment := range slashParts {
		base := strings.Trim(segment, ".:-")
		if base == "" {
			continue
		}
		frags = append(frags, base)
		dotParts := strings.Split(base, ".")
		if len(dotParts) >= minSplitParts {
			frags = append(frags, dotParts[len(dotParts)-2]+"."+dotParts[len(dotParts)-1])
		}
		if len(dotParts) == ipv4LeakPrefixParts {
			frags = append(frags, strings.Join(dotParts[:3], ".")+".0")
		}
		colonParts := strings.Split(base, ":")
		if len(colonParts) >= ipv6LeakPrefixParts {
			frags = append(frags, strings.Join(colonParts[:ipv6LeakPrefixParts], ":"))
		}
	}

	return frags
}

func sortDiagnostics(diags []Diagnostic) {
	slices.SortFunc(diags, func(a, b Diagnostic) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}

		return strings.Compare(a.Rule, b.Rule)
	})
}
