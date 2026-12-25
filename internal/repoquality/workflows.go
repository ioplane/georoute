package repoquality

import (
	"fmt"
	"strings"
)

const shaPinHexLen = 40

// CheckWorkflowYAML verifies that a GitHub Actions workflow declares explicit
// permissions, pins every external action to a full 40-char commit SHA, and
// runs at most one direct command per `run:` step without shell chaining.
func CheckWorkflowYAML(workflowPath, content string) []Diagnostic {
	var (
		diags          []Diagnostic
		hasPermissions bool
		lines          = strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	)

	for idx, rawLine := range lines {
		lineNo := idx + 1
		codeOnly := stripYAMLComment(rawLine)
		trimmed := strings.TrimSpace(codeOnly)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "permissions:") {
			hasPermissions = true
		}
		if usesVal, ok := cutYAMLKeyValue(trimmed, "uses:"); ok {
			if msg := validateActionUsesPin(usesVal); msg != "" {
				diags = append(diags, Diagnostic{
					Path:    workflowPath,
					Line:    lineNo,
					Rule:    ruleWorkflowSHAPin,
					Message: msg,
				})
			}
		}
		if runVal, ok := cutYAMLKeyValue(trimmed, "run:"); ok {
			if msg := validateSingleCommandRun(runVal); msg != "" {
				diags = append(diags, Diagnostic{
					Path:    workflowPath,
					Line:    lineNo,
					Rule:    ruleWorkflowSingleRun,
					Message: msg,
				})
			}
		}
	}

	if !hasPermissions {
		diags = append(diags, Diagnostic{
			Path:    workflowPath,
			Line:    1,
			Rule:    ruleWorkflowPermissions,
			Message: "workflow must declare explicit GITHUB_TOKEN permissions",
		})
	}

	return diags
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
		case ch == '"' && !inSingle:
			inDouble = !inDouble
		case ch == '#' && !inSingle && !inDouble:
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}

	return line
}

func cutYAMLKeyValue(trimmed, key string) (string, bool) {
	if rest, ok := strings.CutPrefix(trimmed, key); ok {
		return strings.Trim(strings.TrimSpace(rest), `"'`), true
	}
	if rest, ok := strings.CutPrefix(trimmed, "- "+key); ok {
		return strings.Trim(strings.TrimSpace(rest), `"'`), true
	}

	return "", false
}

func validateActionUsesPin(usesVal string) string {
	if usesVal == "" {
		return "empty uses: target in workflow"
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

func validateSingleCommandRun(runVal string) string {
	if runVal == "" || runVal == "|" || runVal == "|-" || runVal == "|+" ||
		runVal == ">" || runVal == ">-" || runVal == ">+" {
		return "multi-line YAML block run: step is forbidden; execute one direct command per step"
	}
	sanitized := stripGHAExpressions(runVal)
	for _, op := range []string{"&&", "||", ";", "|", "$(", "`", ">", "<"} {
		if strings.Contains(sanitized, op) {
			return fmt.Sprintf("shell operator %q is forbidden in workflow run: step", op)
		}
	}

	return ""
}

func stripGHAExpressions(input string) string {
	var out strings.Builder
	for offset := 0; offset < len(input); {
		start := strings.Index(input[offset:], "${{")
		if start < 0 {
			out.WriteString(input[offset:])

			break
		}
		out.WriteString(input[offset : offset+start])
		end := strings.Index(input[offset+start:], "}}")
		if end < 0 {
			break
		}
		out.WriteString("GHA_EXPR")
		offset += start + end + len("}}")
	}

	return out.String()
}
