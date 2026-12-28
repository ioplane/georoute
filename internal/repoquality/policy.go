package repoquality

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"text/template"
	"text/template/parse"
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
	ruleGoReleaserTemplate       = "goreleaser-template"
	goReleaserPath               = ".goreleaser.yml"
	goReleaserRootTemplateName   = "\x00goreleaser-root"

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

	if err = checkDependencies(ctx, root); err != nil {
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
	report.Diagnostics = append(report.Diagnostics, contractParity(root, files)...)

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
		} else if rel == goReleaserPath {
			report.Diagnostics = append(report.Diagnostics, Diagnostic{
				Path: rel, Line: 1, Rule: ruleGoReleaserTemplate,
				Message: "GoReleaser YAML must be valid UTF-8 without NUL bytes and within size bounds",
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
	if rel == goReleaserPath {
		report.Diagnostics = append(report.Diagnostics, checkGoReleaserTemplates(content)...)
	}

	return nil
}

type releaseScalar struct {
	key, value string
	offsets    []int // Start of each physical block line in the decoded value.
	line       int
	indent     int
	list       bool
}

func releaseScalars(content string) iter.Seq2[releaseScalar, string] {
	return func(yield func(releaseScalar, string) bool) {
		normalized := strings.ReplaceAll(content, "\r\n", "\n")
		lines := strings.Split(strings.ReplaceAll(normalized, "\r", "\n"), "\n")
		for i := 0; i < len(lines); {
			raw := stripYAMLComment(lines[i])
			i++
			if trimYAMLSpace(raw) == "" {
				continue
			}
			s, msg := parseReleaseLine(raw, i)
			if msg == "" && isYAMLBlockScalar(s.value) {
				i, msg = s.readBlock(lines, i)
			} else if msg == "" {
				s.value, msg = decodeReleaseScalar(s.value)
			}
			if !yield(s, msg) {
				return
			}
		}
	}
}

func parseReleaseLine(raw string, line int) (releaseScalar, string) {
	indent, tab := measureIndent(raw)
	body := trimYAMLSpace(raw)
	s := releaseScalar{line: line, indent: indent, list: isYAMLListItemPrefix(body)}
	if tab || strings.ContainsAny(raw, "\r\u0085\u2028\u2029\ufeff") {
		return s, "unsupported YAML indentation or line separator"
	}
	if s.list {
		body = trimYAMLSpace(body[1:])
		if body == "" {
			return s, ""
		}
	}
	key, rest, mapping, msg := splitYAMLMappingKey(body)
	if msg != "" {
		return s, msg
	}
	s.value = body
	if mapping {
		s.indent = len(strings.TrimRight(raw, " \t")) - len(body)
		s.key = key
		s.value = trimYAMLSpace(rest)
	} else if !s.list && body != "---" {
		return s, "expected a YAML mapping or sequence entry"
	}
	if hasDisallowedYAMLNodeSyntax(body) && mapping {
		return s, "unsupported YAML mapping key"
	}

	return s, ""
}

func decodeReleaseScalar(raw string) (string, string) {
	if raw == "" || raw[0] == '"' || raw[0] == '\'' {
		return unquoteYAMLScalar(raw)
	}
	// Quotes inside a plain scalar do not protect a YAML comment.
	for i, ch := range raw {
		if ch == '#' && i > 0 && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			raw = trimYAMLSpace(raw[:i])

			break
		}
	}
	if isYAMLListItemPrefix(raw) || (hasDisallowedYAMLNodeSyntax(raw) && !strings.HasPrefix(raw, "{{")) {
		return "", "unsupported YAML collection, tag or alias"
	}
	if _, _, mapping, msg := splitUnquotedYAMLKey(raw); mapping || msg != "" {
		return "", "unexpected YAML mapping inside a plain scalar"
	}

	return raw, ""
}

func (s *releaseScalar) readBlock(lines []string, start int) (int, string) {
	header := s.value
	switch header {
	case "|", "|-", "|+", ">", ">-", ">+":
	default:
		return start, "unsupported YAML block scalar header"
	}
	end, indent, maxLeadingBlankIndent := start, -1, 0
	for ; end < len(lines) && (end < len(lines)-1 || lines[end] != ""); end++ {
		raw := lines[end]
		spaces := len(raw) - len(strings.TrimLeft(raw, " "))
		if spaces == len(raw) {
			if indent < 0 {
				maxLeadingBlankIndent = max(maxLeadingBlankIndent, spaces)
			}

			continue
		}
		if spaces <= s.indent || (spaces < indent && strings.HasPrefix(trimYAMLSpace(raw), "#")) {
			break
		}
		if indent < 0 {
			indent = spaces
		}
		if spaces < indent {
			return end, "inconsistent YAML block indentation"
		}
	}
	if indent >= 0 && maxLeadingBlankIndent > indent {
		return end, "over-indented leading blank line in YAML block"
	}
	s.decodeBlock(lines[start:end], header, indent, end < len(lines))

	return end, ""
}

func (s *releaseScalar) decodeBlock(body []string, header string, indent int, finalBreak bool) {
	var out strings.Builder
	previous, plain := -1, false
	for i, text := range body {
		if indent < 0 || len(text) <= indent {
			s.offsets = append(s.offsets, out.Len())

			continue
		}
		text = text[indent:]
		current := text[0] != ' ' && text[0] != '\t'
		breaks := i - previous
		if previous == -1 || (header[0] == '>' && plain && current) {
			breaks--
			if breaks == 0 && previous != -1 {
				out.WriteByte(' ')
			}
		}
		out.WriteString(strings.Repeat("\n", breaks))
		s.offsets = append(s.offsets, out.Len())
		out.WriteString(text)
		previous, plain = i, current
	}
	trailing := len(body) - previous - 1
	if previous >= 0 && finalBreak {
		trailing++
	}
	out.WriteString(blockEnding(header, trailing, previous >= 0))
	s.value = out.String()
}

func blockEnding(header string, trailing int, hasText bool) string {
	switch {
	case strings.HasSuffix(header, "+"):
		return strings.Repeat("\n", trailing)
	case len(header) == 1 && hasText && trailing > 0:
		return "\n"
	default:
		return ""
	}
}

func releasePath(parents []releaseScalar, s releaseScalar) []releaseScalar {
	for len(parents) > 0 && parents[len(parents)-1].indent >= s.indent {
		if s.list && s.key == "" && parents[len(parents)-1].indent == s.indent {
			break
		}
		parents = parents[:len(parents)-1]
	}
	if s.key != "" {
		parents = append(parents, s)
	}
	return parents
}

func checkGoReleaserTemplates(content string) []Diagnostic {
	var diags []Diagnostic
	var parents []releaseScalar
	for s, msg := range releaseScalars(content) {
		if msg != "" {
			diags = append(diags, Diagnostic{Path: goReleaserPath, Line: s.line, Rule: ruleGoReleaserTemplate, Message: msg})

			continue
		}
		parents = releasePath(parents, s)
		if s.key != "" {
			key := releaseScalar{value: s.key, line: s.line}
			diags = key.checkTemplate(diags, false)
		}
		buildHook := len(parents) >= 3 && parents[0].key == "builds" && parents[1].key == "hooks" &&
			(parents[2].key == "pre" || parents[2].key == "post")
		diags = s.checkTemplate(diags, buildHook)
	}

	return diags
}

func (s *releaseScalar) checkTemplate(diags []Diagnostic, buildHook bool) []Diagnostic {
	if !strings.Contains(s.value, "{{") && !strings.Contains(s.value, "}}") {
		return diags
	}
	pos, msg := validateReleaseTemplate(s.value, buildHook)
	if msg == "" {
		return diags
	}
	msg = strings.ReplaceAll(msg, goReleaserRootTemplateName, "release")
	line := s.line
	for _, offset := range s.offsets {
		if offset > pos {
			break
		}
		line++
	}

	return append(diags, Diagnostic{Path: goReleaserPath, Line: line, Rule: ruleGoReleaserTemplate, Message: msg})
}

func validateReleaseTemplate(value string, buildHook bool) (int, string) {
	start := strings.Index(value, "{{")
	tmpl, err := template.New(goReleaserRootTemplateName).Option("missingkey=error").Parse(value)
	// An escaped definition can match the sentinel, but cannot match two distinct root names.
	if err == nil && len(tmpl.Templates()) == 1 && strings.Contains(value, "define") {
		tmpl, err = template.New("release").Option("missingkey=error").Parse(value)
	}
	if err != nil {
		return start, "parse release template: " + err.Error()
	}
	if len(tmpl.Templates()) != 1 {
		return start, "named release templates and blocks are forbidden"
	}
	fields := goReleaserFields("", buildHook)
	if bad := fields.invalidNode(tmpl.Root); bad != nil {
		switch bad.(type) {
		case *parse.WithNode, *parse.RangeNode:
			return int(bad.Position()), "with and range actions are forbidden in GoReleaser templates because they rebind dot"
		}

		return int(bad.Position()), fmt.Sprintf("unsupported release template expression: %s", bad)
	}
	for _, data := range []releaseFields{fields, goReleaserFields("rc.1", buildHook)} {
		if err := tmpl.Execute(io.Discard, data); err != nil {
			return start, fmt.Sprintf("render with Prerelease=%q: %v", data["Prerelease"], err)
		}
	}

	return 0, ""
}

type releaseFields map[string]any

func goReleaserFields(prerelease string, buildHook bool) releaseFields {
	version := "2.2.1"
	if prerelease != "" {
		version += "-" + prerelease
	}

	fields := releaseFields{
		"Version": version, "Prerelease": prerelease, "IsSnapshot": false,
		"ProjectName": "georoute", "Os": "linux", "Arch": "amd64", "ArtifactName": "georoute.tar.gz",
		"FullCommit": strings.Repeat("a", 40), "Date": "2026-01-01T00:00:00Z", "CommitTimestamp": int64(1767225600),
	}
	if buildHook {
		// https://goreleaser.com/customization/builds/hooks/
		fields["Path"] = "/tmp/dist/georoute"
	}
	return fields
}

func (f releaseFields) invalidNode(node parse.Node) parse.Node {
	switch n := node.(type) {
	case *parse.ListNode:
		if n != nil {
			return firstInvalid(f, n.Nodes)
		}
	case *parse.ActionNode:
		return f.invalidNode(n.Pipe)
	case *parse.PipeNode:
		if bad := firstInvalid(f, n.Decl); bad != nil {
			return bad
		}

		return firstInvalid(f, n.Cmds)
	case *parse.CommandNode:
		return firstInvalid(f, n.Args)
	case *parse.IfNode:
		return firstInvalid(f, []parse.Node{n.Pipe, n.List, n.ElseList})
	case *parse.WithNode, *parse.RangeNode, *parse.TemplateNode:
		return n
	case *parse.ChainNode:
		return f.invalidChain(n)
	default:
		return f.invalidTerm(node)
	}

	return nil
}

func firstInvalid[T parse.Node](fields releaseFields, nodes []T) parse.Node {
	for _, node := range nodes {
		if bad := fields.invalidNode(node); bad != nil {
			return bad
		}
	}

	return nil
}

func (f releaseFields) invalidChain(n *parse.ChainNode) parse.Node {
	if bad := f.invalidNode(n.Node); bad != nil {
		return bad
	}
	// Only (.).Field can select a top-level field through a parenthesized pipeline.
	pipe, ok := n.Node.(*parse.PipeNode)
	if !ok || len(pipe.Cmds) != 1 || len(pipe.Cmds[0].Args) != 1 {
		return n
	}
	if _, dot := pipe.Cmds[0].Args[0].(*parse.DotNode); !dot || !f.allowedField(n.Field) {
		return n
	}

	return nil
}

func (f releaseFields) invalidTerm(node parse.Node) parse.Node {
	switch n := node.(type) {
	case *parse.FieldNode:
		if !f.allowedField(n.Ident) {
			return n
		}
	case *parse.VariableNode:
		if len(n.Ident) > 1 && (n.Ident[0] != "$" || !f.allowedField(n.Ident[1:])) {
			return n
		}
	case *parse.IdentifierNode:
		if n.Ident == "index" || n.Ident == "call" {
			return n
		}
	case *parse.TextNode:
		if bytes.Contains(n.Text, []byte("}}")) {
			return n
		}
	case *parse.DotNode, *parse.NilNode, *parse.BoolNode, *parse.NumberNode, *parse.StringNode,
		*parse.CommentNode, *parse.BreakNode, *parse.ContinueNode:
	default:
		return node
	}

	return nil
}

func (f releaseFields) allowedField(names []string) bool {
	if len(names) != 1 {
		return false
	}
	_, ok := f[names[0]]

	return ok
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
