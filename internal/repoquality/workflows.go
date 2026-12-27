package repoquality

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	shaPinHexLen             = 40
	blacksmithRunnerAMD64    = "blacksmith-4vcpu-ubuntu-2404"
	blacksmithRunnerARM64    = "blacksmith-4vcpu-ubuntu-2404-arm"
	allowedBlacksmithRunners = blacksmithRunnerAMD64 + " or " + blacksmithRunnerARM64
	hexEscapeDigits          = 2
	unicodeEscapeDigits      = 4
	unicodeLongEscapeDigits  = 8
	hexRadixShift            = 4
	hexAlphaOffset           = 10
)

type parsedYAMLLine struct {
	key            string
	rawVal         string
	unquotedVal    string
	indent         int
	keyIndent      int
	lineNo         int
	isListItem     bool
	hasKeyValue    bool
	hasNonEmptyRaw bool
	hasTab         bool
}

type workflowScanState struct {
	seenJobNames      map[string]bool
	workflowPath      string
	curJobName        string
	diags             []Diagnostic
	curJobLine        int
	jobsIndent        int
	jobIndent         int
	curJobPropIndent  int
	blockScalarIndent int
	maxAllowedIndent  int
	jobCount          int
	hasPermissions    bool
	seenJobsSection   bool
	inJobs            bool
	jobsDiagnosed     bool
	curJobHasRunsOn   bool
	inBlockScalar     bool
}

// CheckWorkflowYAML verifies that a GitHub Actions workflow uses restricted
// block YAML, declares explicit permissions, assigns every job under `jobs:`
// to a pinned Blacksmith runner, pins every external action to a full
// 40-char commit SHA, and runs at most one direct command per `run:` step.
func CheckWorkflowYAML(workflowPath, content string) []Diagnostic {
	state := workflowScanState{
		seenJobNames:     make(map[string]bool),
		workflowPath:     workflowPath,
		jobIndent:        -1,
		curJobPropIndent: -1,
		maxAllowedIndent: -1,
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if strings.ContainsAny(normalized, "\x00\ufeff") {
		state.emit(1, ruleWorkflowBlockYAML,
			"NUL byte or UTF-8 BOM is forbidden in workflow YAML")
		normalized = strings.NewReplacer("\x00", "\n", "\ufeff", "\n").Replace(normalized)
	}
	if strings.ContainsAny(normalized, "\r\u0085\u2028\u2029") {
		state.emit(1, ruleWorkflowBlockYAML,
			"bare CR or Unicode line separator is forbidden in workflow YAML")
		normalized = strings.NewReplacer(
			"\r", "\n",
			"\u0085", "\n",
			"\u2028", "\n",
			"\u2029", "\n",
		).Replace(normalized)
	}
	lines := strings.Split(normalized, "\n")

	for idx, rawLine := range lines {
		state.processRawLine(rawLine, idx+1)
	}
	state.finish()

	return state.diags
}

func trimYAMLSpace(raw string) string {
	return strings.Trim(raw, " \t")
}

func (s *workflowScanState) processRawLine(rawLine string, lineNo int) {
	if s.inBlockScalar {
		if trimYAMLSpace(rawLine) == "" {
			return
		}
		indent, _ := measureIndent(rawLine)
		if indent > s.blockScalarIndent {
			return
		}
		s.inBlockScalar = false
		s.maxAllowedIndent = -1
	}

	codeOnly := stripYAMLComment(rawLine)
	if trimYAMLSpace(codeOnly) == "" {
		return
	}

	parsed, errMsg := parseWorkflowYAMLLine(codeOnly, lineNo)
	if errMsg != "" {
		s.emit(lineNo, s.structuralRuleForIndent(parsed.indent), errMsg)

		return
	}
	s.processParsedLine(parsed)
}

func (s *workflowScanState) structuralRuleForIndent(indent int) string {
	if s.inJobs && (s.jobIndent < 0 || indent <= s.jobIndent) {
		return ruleWorkflowBlacksmithRunner
	}

	return ruleWorkflowBlockYAML
}

func (s *workflowScanState) processParsedLine(line parsedYAMLLine) {
	if line.hasTab {
		s.emit(line.lineNo, ruleWorkflowBlockYAML, "tab indentation is forbidden in workflow YAML")
	}
	if s.maxAllowedIndent >= 0 && line.indent > s.maxAllowedIndent {
		s.emit(line.lineNo, s.structuralRuleForIndent(line.indent),
			"multi-line scalar continuation or child block under scalar value is forbidden")

		return
	}
	if !line.hasKeyValue && !line.isListItem {
		s.emit(line.lineNo, s.structuralRuleForIndent(line.indent),
			"multi-line plain scalars and YAML directives are forbidden in workflows")

		return
	}
	if s.inJobs && line.indent <= s.jobsIndent {
		s.flushCurrentJob()
		s.inJobs = false
	}
	s.recordTopLevelAndMergeKeys(line)
	s.routeJobsSection(line)
	s.inspectStepAndActionKeys(line)
	s.updateNextIndentBound(line)
}

func (s *workflowScanState) updateNextIndentBound(line parsedYAMLLine) {
	if line.hasKeyValue {
		if isYAMLBlockScalar(line.rawVal) {
			s.inBlockScalar = true
			s.blockScalarIndent = line.keyIndent
			s.maxAllowedIndent = -1

			return
		}
		if line.rawVal != "" {
			s.maxAllowedIndent = line.keyIndent

			return
		}
		s.maxAllowedIndent = -1

		return
	}
	if line.isListItem && line.hasNonEmptyRaw {
		s.maxAllowedIndent = line.indent

		return
	}
	s.maxAllowedIndent = -1
}

func (s *workflowScanState) recordTopLevelAndMergeKeys(line parsedYAMLLine) {
	if !line.hasKeyValue {
		return
	}
	if !line.isListItem && line.indent == 0 && line.key == "permissions" {
		s.hasPermissions = true
	}
	if line.key == "<<" {
		s.emit(line.lineNo, s.structuralRuleForIndent(line.indent), "YAML merge key <<: is forbidden in workflows")
	}
}

func (s *workflowScanState) routeJobsSection(line parsedYAMLLine) {
	if s.inJobs {
		s.processJobsChildLine(line)

		return
	}
	if line.hasKeyValue && !line.isListItem && line.indent == 0 && line.key == "jobs" {
		s.enterJobsSection(line)
	}
}

func (s *workflowScanState) enterJobsSection(line parsedYAMLLine) {
	if s.seenJobsSection {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner, "duplicate top-level jobs: key in workflow")
		s.jobsDiagnosed = true

		return
	}
	s.seenJobsSection = true
	s.inJobs = true
	s.jobsIndent = line.indent
	s.jobIndent = -1
	if line.rawVal != "" && !isYAMLBlockScalar(line.rawVal) {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner,
			"jobs: must use block YAML mapping with explicit job definitions")
		s.jobsDiagnosed = true
		s.inJobs = false
	}
}

func (s *workflowScanState) processJobsChildLine(line parsedYAMLLine) {
	if s.jobIndent < 0 {
		if line.isListItem || !line.hasKeyValue {
			s.emit(line.lineNo, ruleWorkflowBlacksmithRunner,
				"jobs: entries must be block YAML job mappings")
			s.jobsDiagnosed = true

			return
		}
		s.jobIndent = line.indent
	}

	if line.indent < s.jobIndent {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner, "inconsistent indentation under jobs:")

		return
	}
	if line.indent == s.jobIndent {
		s.startJobDefinition(line)

		return
	}
	s.inspectJobProperty(line)
}

func (s *workflowScanState) startJobDefinition(line parsedYAMLLine) {
	s.flushCurrentJob()
	if line.isListItem || !line.hasKeyValue || line.key == "" {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner,
			"workflow job definition under jobs: must be a named mapping")
		s.curJobName = ""
		s.jobsDiagnosed = true

		return
	}
	if s.seenJobNames[line.key] {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner,
			fmt.Sprintf("duplicate workflow job %q under jobs:", line.key))
	}
	s.seenJobNames[line.key] = true

	s.curJobName = line.key
	s.curJobLine = line.lineNo
	s.curJobPropIndent = -1
	s.curJobHasRunsOn = false
	s.jobCount++

	if line.rawVal != "" {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner,
			fmt.Sprintf("workflow job %q must use block YAML mapping and declare runs-on: %s",
				line.key, allowedBlacksmithRunners))
		s.curJobHasRunsOn = true
	}
}

func (s *workflowScanState) inspectJobProperty(line parsedYAMLLine) {
	if s.curJobName == "" || !line.hasKeyValue {
		return
	}
	if s.curJobPropIndent < 0 && !line.isListItem {
		s.curJobPropIndent = line.indent
	}
	if !line.isListItem && s.curJobPropIndent >= 0 && line.indent < s.curJobPropIndent {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner,
			fmt.Sprintf("inconsistent property indentation in workflow job %q", s.curJobName))

		return
	}
	if line.key != "runs-on" {
		return
	}
	if line.isListItem || line.indent != s.curJobPropIndent {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner,
			"runs-on: must be a direct mapping property of its workflow job")

		return
	}
	if s.curJobHasRunsOn {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner,
			fmt.Sprintf("duplicate runs-on: key in workflow job %q", s.curJobName))
	}
	s.curJobHasRunsOn = true
	if msg := validateBlacksmithRunner(line.rawVal, line.unquotedVal); msg != "" {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner, msg)
	}
}

func (s *workflowScanState) inspectStepAndActionKeys(line parsedYAMLLine) {
	if !line.hasKeyValue {
		return
	}
	if hasDisallowedYAMLNodeSyntax(line.rawVal) &&
		(!s.inJobs || line.indent != s.jobIndent) &&
		line.key != "runs-on" {
		s.emit(line.lineNo, s.structuralRuleForIndent(line.indent),
			fmt.Sprintf("flow collection or YAML tag/anchor on %q is forbidden in workflows", line.key))
	}
	if !s.inJobs && line.key == "runs-on" {
		s.emit(line.lineNo, ruleWorkflowBlacksmithRunner,
			"runs-on: must appear only as a direct property of a job under jobs:")
	}
	if line.key == "uses" {
		if msg := validateActionUsesPin(line.unquotedVal); msg != "" {
			s.emit(line.lineNo, ruleWorkflowSHAPin, msg)
		}
	}
	if line.key == "run" {
		if msg := validateSingleCommandRun(line.rawVal, line.unquotedVal); msg != "" {
			s.emit(line.lineNo, ruleWorkflowSingleRun, msg)
		}
	}
}

func (s *workflowScanState) flushCurrentJob() {
	if s.curJobName != "" && !s.curJobHasRunsOn {
		s.emit(s.curJobLine, ruleWorkflowBlacksmithRunner,
			fmt.Sprintf("workflow job %q must declare runs-on: %s", s.curJobName, allowedBlacksmithRunners))
	}
	s.curJobName = ""
}

func (s *workflowScanState) finish() {
	if s.inJobs {
		s.flushCurrentJob()
		s.inJobs = false
	}
	if !s.jobsDiagnosed && s.jobCount == 0 {
		s.emit(1, ruleWorkflowBlacksmithRunner,
			"workflow must declare at least one job under jobs: with runs-on: "+allowedBlacksmithRunners)
	}
	if !s.hasPermissions {
		s.emit(1, ruleWorkflowPermissions, "workflow must declare explicit GITHUB_TOKEN permissions")
	}
}

func (s *workflowScanState) emit(line int, rule, msg string) {
	s.diags = append(s.diags, Diagnostic{
		Path:    s.workflowPath,
		Line:    line,
		Rule:    rule,
		Message: msg,
	})
}

func measureIndent(raw string) (int, bool) {
	indent := 0
	hasTab := false
	for i := range len(raw) {
		switch raw[i] {
		case ' ':
			indent++
		case '\t':
			indent++
			hasTab = true
		default:
			return indent, hasTab
		}
	}

	return indent, hasTab
}

func isYAMLListItemPrefix(s string) bool {
	return s == "-" || strings.HasPrefix(s, "- ") || strings.HasPrefix(s, "-\t")
}

func parseWorkflowYAMLLine(codeOnly string, lineNo int) (parsedYAMLLine, string) {
	indent, hasTab := measureIndent(codeOnly)
	trimmed := trimYAMLSpace(codeOnly)
	res := parsedYAMLLine{
		indent:    indent,
		keyIndent: indent,
		lineNo:    lineNo,
		hasTab:    hasTab,
	}

	body := trimmed
	if isYAMLListItemPrefix(body) {
		res.isListItem = true
		afterDash := body[1:]
		extraWS, extraTab := measureIndent(afterDash)
		res.hasTab = res.hasTab || extraTab
		res.keyIndent = indent + 1 + extraWS
		body = trimYAMLSpace(afterDash)
	}
	if body == "" {
		return res, ""
	}
	if res.isListItem && isYAMLListItemPrefix(body) {
		return res, "nested inline YAML sequence entries (- -) are forbidden in workflow files"
	}
	res.hasNonEmptyRaw = true
	if hasDisallowedYAMLNodeSyntax(body) && !strings.HasPrefix(body, "\"") && !strings.HasPrefix(body, "'") {
		return res, "flow YAML collections, tags, and anchors/aliases are forbidden in workflow files"
	}

	key, rest, hasKey, errMsg := splitYAMLMappingKey(body)
	if errMsg != "" {
		return res, errMsg
	}
	if !hasKey {
		val, scalarErr := unquoteYAMLScalar(body)
		if scalarErr != "" {
			return res, scalarErr
		}
		if hasNonASCIIWhitespaceOrControl(val) {
			return res, "non-ASCII whitespace or control character in workflow list item"
		}

		return res, ""
	}

	rawVal := trimYAMLSpace(rest)
	unquotedVal, valErr := unquoteYAMLScalar(rawVal)
	if valErr != "" {
		return res, valErr
	}
	res.hasKeyValue = true
	res.key = key
	res.rawVal = rawVal
	res.unquotedVal = unquotedVal

	return res, ""
}

func hasDisallowedYAMLNodeSyntax(raw string) bool {
	if raw == "" {
		return false
	}
	switch raw[0] {
	case '{', '[', '&', '*', '!', '?', '%':
		return true
	default:
		return false
	}
}

func splitYAMLMappingKey(body string) (string, string, bool, string) {
	switch body[0] {
	case '"':
		key, afterQuote, errMsg := parseDoubleQuotedYAML(body)
		if errMsg != "" {
			return "", "", false, errMsg
		}
		afterWS := strings.TrimLeft(afterQuote, " \t")
		if rest, ok := strings.CutPrefix(afterWS, ":"); ok && isYAMLColonBoundary(rest) {
			return key, rest, true, ""
		}

		return "", "", false, ""
	case '\'':
		key, afterQuote, errMsg := parseSingleQuotedYAML(body)
		if errMsg != "" {
			return "", "", false, errMsg
		}
		afterWS := strings.TrimLeft(afterQuote, " \t")
		if rest, ok := strings.CutPrefix(afterWS, ":"); ok && isYAMLColonBoundary(rest) {
			return key, rest, true, ""
		}

		return "", "", false, ""
	default:
		return splitUnquotedYAMLKey(body)
	}
}

func splitUnquotedYAMLKey(body string) (string, string, bool, string) {
	for i := range len(body) {
		if body[i] != ':' {
			continue
		}
		rest := body[i+1:]
		if !isYAMLColonBoundary(rest) {
			continue
		}
		key := strings.TrimRight(body[:i], " \t")
		if key == "" {
			return "", "", false, "empty YAML mapping key in workflow"
		}
		if hasNonASCIIWhitespaceOrControl(key) {
			return "", "", false, "non-ASCII whitespace or control character in YAML mapping key"
		}

		return key, rest, true, ""
	}

	return "", "", false, ""
}

func isYAMLColonBoundary(rest string) bool {
	return rest == "" || rest[0] == ' ' || rest[0] == '\t'
}

func hasNonASCIIWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if r == ' ' || r == '\t' {
			continue
		}
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}

	return false
}

func unquoteYAMLScalar(raw string) (string, string) {
	if raw == "" {
		return "", ""
	}
	switch raw[0] {
	case '"':
		val, after, errMsg := parseDoubleQuotedYAML(raw)
		if errMsg != "" {
			return "", errMsg
		}
		if trimYAMLSpace(after) != "" {
			return "", "unexpected trailing tokens after double-quoted YAML scalar"
		}

		return val, ""
	case '\'':
		val, after, errMsg := parseSingleQuotedYAML(raw)
		if errMsg != "" {
			return "", errMsg
		}
		if trimYAMLSpace(after) != "" {
			return "", "unexpected trailing tokens after single-quoted YAML scalar"
		}

		return val, ""
	default:
		return raw, ""
	}
}

func parseSingleQuotedYAML(src string) (string, string, string) {
	var out strings.Builder
	i := 1
	for i < len(src) {
		if src[i] == '\'' {
			if i+1 < len(src) && src[i+1] == '\'' {
				out.WriteByte('\'')
				i += 2

				continue
			}

			return out.String(), src[i+1:], ""
		}
		out.WriteByte(src[i])
		i++
	}

	return "", "", "unterminated single-quoted YAML scalar"
}

func parseDoubleQuotedYAML(src string) (string, string, string) {
	var out strings.Builder
	i := 1
	for i < len(src) {
		ch := src[i]
		if ch == '"' {
			return out.String(), src[i+1:], ""
		}
		if ch != '\\' {
			out.WriteByte(ch)
			i++

			continue
		}
		if i+1 >= len(src) {
			return "", "", "unterminated escape in double-quoted YAML scalar"
		}
		decoded, advance, errMsg := decodeYAMLEscape(src[i+1:])
		if errMsg != "" {
			return "", "", errMsg
		}
		out.WriteString(decoded)
		i += 1 + advance
	}

	return "", "", "unterminated double-quoted YAML scalar"
}

const yamlSingleEscapes = "0\x00a\ab\bt\t\t\tn\nv\vf\fr\re\x1b  \"\"//\\\\"

func decodeYAMLEscape(esc string) (string, int, string) {
	for i := 0; i < len(yamlSingleEscapes); i += 2 {
		if esc[0] == yamlSingleEscapes[i] {
			return yamlSingleEscapes[i+1 : i+2], 1, ""
		}
	}
	switch esc[0] {
	case 'N':
		return "\u0085", 1, ""
	case '_':
		return "\u00a0", 1, ""
	case 'L':
		return "\u2028", 1, ""
	case 'P':
		return "\u2029", 1, ""
	case 'x':
		return decodeHexRuneEscape(esc[1:], hexEscapeDigits)
	case 'u':
		return decodeHexRuneEscape(esc[1:], unicodeEscapeDigits)
	case 'U':
		return decodeHexRuneEscape(esc[1:], unicodeLongEscapeDigits)
	default:
		return "", 0, "unsupported escape sequence in double-quoted YAML scalar"
	}
}

func decodeHexRuneEscape(hexPart string, digits int) (string, int, string) {
	if len(hexPart) < digits {
		return "", 0, "truncated hex escape in double-quoted YAML scalar"
	}
	var codepoint rune
	for i := range digits {
		nibble, ok := parseHexNibble(hexPart[i])
		if !ok {
			return "", 0, "invalid hex escape in double-quoted YAML scalar"
		}
		codepoint = (codepoint << hexRadixShift) | nibble
	}
	if codepoint > utf8.MaxRune || !utf8.ValidRune(codepoint) {
		return "", 0, "invalid Unicode scalar value in double-quoted YAML scalar"
	}

	return string(codepoint), 1 + digits, ""
}

func parseHexNibble(ch byte) (rune, bool) {
	switch {
	case ch >= '0' && ch <= '9':
		return rune(ch - '0'), true
	case ch >= 'a' && ch <= 'f':
		return rune(ch-'a') + hexAlphaOffset, true
	case ch >= 'A' && ch <= 'F':
		return rune(ch-'A') + hexAlphaOffset, true
	default:
		return 0, false
	}
}

func stripYAMLComment(line string) string {
	var (
		inSingle bool
		inDouble bool
	)
	for i := range len(line) {
		ch := line[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
		case ch == '"' && !inSingle && !isEscapedDoubleQuote(line, i):
			inDouble = !inDouble
		case ch == '#' && !inSingle && !inDouble:
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}

	return line
}

func isEscapedDoubleQuote(line string, idx int) bool {
	backslashes := 0
	for i := idx - 1; i >= 0 && line[i] == '\\'; i-- {
		backslashes++
	}

	return backslashes%2 == 1
}

func isYAMLBlockScalar(rawVal string) bool {
	return strings.HasPrefix(rawVal, "|") || strings.HasPrefix(rawVal, ">")
}

func validateBlacksmithRunner(rawVal, unquotedVal string) string {
	if rawVal == "" || isYAMLBlockScalar(rawVal) {
		return "empty or multi-line runs-on: target in workflow"
	}
	if hasDisallowedYAMLNodeSyntax(rawVal) {
		return fmt.Sprintf("flow collection, tag, or alias runs-on: %s is forbidden; use %s",
			rawVal, allowedBlacksmithRunners)
	}
	if unquotedVal != blacksmithRunnerAMD64 && unquotedVal != blacksmithRunnerARM64 {
		return fmt.Sprintf("workflow job runner %q must use %s", unquotedVal, allowedBlacksmithRunners)
	}

	return ""
}

func validateActionUsesPin(usesVal string) string {
	if usesVal == "" {
		return "empty uses: target in workflow"
	}
	for _, r := range usesVal {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Sprintf("whitespace or control character in uses: target %q", usesVal)
		}
	}
	if strings.HasPrefix(usesVal, "./") || strings.HasPrefix(usesVal, "docker://") {
		if strings.HasPrefix(usesVal, "docker://") && !strings.Contains(usesVal, "@sha256:") {
			return fmt.Sprintf("docker action %q must be digest-pinned (@sha256:...)", usesVal)
		}

		return ""
	}
	actionName, ref, ok := strings.Cut(usesVal, "@")
	if !ok || actionName == "" || !isFullHexCommitSHA(ref) {
		return fmt.Sprintf("external action %q must be pinned to a full 40-char commit SHA", usesVal)
	}

	return ""
}

func isFullHexCommitSHA(ref string) bool {
	if len(ref) != shaPinHexLen {
		return false
	}
	for i := range len(ref) {
		ch := ref[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
			return false
		}
	}

	return true
}

func validateSingleCommandRun(rawVal, unquotedVal string) string {
	if rawVal == "" || isYAMLBlockScalar(rawVal) {
		return "multi-line YAML block run: step is forbidden; execute one direct command per step"
	}
	for _, r := range unquotedVal {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return "decoded control character or line separator in quoted run: step is forbidden"
		}
	}
	if strings.Contains(rawVal, "${{") || strings.Contains(unquotedVal, "${{") {
		return "GitHub Actions ${{ ... }} expression in run: step is forbidden; pass dynamic values via env:"
	}
	for _, op := range []string{"&&", "||", ";", "|", "$(", "`", ">", "<", "&"} {
		if strings.Contains(unquotedVal, op) {
			return fmt.Sprintf("shell operator %q is forbidden in workflow run: step", op)
		}
	}

	return ""
}
