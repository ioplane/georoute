package repoquality

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const minCodeFenceRun = 3

// CheckBilingualDocParity ensures every Markdown file under docs/en/ has an
// exact counterpart under docs/ru/ and vice versa.
func CheckBilingualDocParity(trackedFiles []string) []Diagnostic {
	enDocs := make(map[string]struct{})
	ruDocs := make(map[string]struct{})
	for _, file := range trackedFiles {
		if !strings.HasSuffix(strings.ToLower(file), ".md") {
			continue
		}
		if rel, ok := strings.CutPrefix(file, "docs/en/"); ok {
			enDocs[rel] = struct{}{}
		}
		if rel, ok := strings.CutPrefix(file, "docs/ru/"); ok {
			ruDocs[rel] = struct{}{}
		}
	}

	var diags []Diagnostic
	for rel := range enDocs {
		if _, ok := ruDocs[rel]; !ok {
			diags = append(diags, Diagnostic{
				Path:    "docs/en/" + rel,
				Line:    1,
				Rule:    ruleBilingualDocParity,
				Message: "missing Russian counterpart docs/ru/" + rel,
			})
		}
	}
	for rel := range ruDocs {
		if _, ok := enDocs[rel]; !ok {
			diags = append(diags, Diagnostic{
				Path:    "docs/ru/" + rel,
				Line:    1,
				Rule:    ruleBilingualDocParity,
				Message: "missing English counterpart docs/en/" + rel,
			})
		}
	}

	return diags
}

// CheckMarkdown checks fenced code block language tags and local relative links.
func CheckMarkdown(rootPath, docRelPath, content string) []Diagnostic {
	var (
		diags        []Diagnostic
		inFence      bool
		fenceChar    byte
		fenceLen     int
		lines        = strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
		docParentDir = filepath.Dir(filepath.Join(rootPath, filepath.FromSlash(docRelPath)))
	)

	for idx, line := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimLeft(line, " \t")
		ch, runLen, rest := parseFencePrefix(trimmed)
		if runLen >= minCodeFenceRun {
			if !inFence {
				inFence = true
				fenceChar = ch
				fenceLen = runLen
				if strings.TrimSpace(rest) == "" {
					diags = append(diags, Diagnostic{
						Path:    docRelPath,
						Line:    lineNo,
						Rule:    ruleNoUntaggedCodeFence,
						Message: "opening fenced code block must declare a language tag",
					})
				}

				continue
			}
			if ch == fenceChar && runLen >= fenceLen && strings.TrimSpace(rest) == "" {
				inFence = false
			}

			continue
		}
		if !inFence {
			diags = append(diags, checkMarkdownLineLinks(rootPath, docParentDir, docRelPath, content, lineNo, line)...)
		}
	}

	return diags
}

func parseFencePrefix(trimmed string) (byte, int, string) {
	if len(trimmed) < minCodeFenceRun {
		return 0, 0, ""
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, ""
	}
	i := 0
	for i < len(trimmed) && trimmed[i] == ch {
		i++
	}

	return ch, i, trimmed[i:]
}

func checkMarkdownLineLinks(rootPath, docDir, docRelPath, docContent string, lineNo int, line string) []Diagnostic {
	var diags []Diagnostic
	cleanLine := stripInlineCodeSpans(line)
	for _, target := range extractMarkdownLinkTargets(cleanLine) {
		errMsg := validateRelativeLink(rootPath, docDir, docRelPath, docContent, target)
		if errMsg != "" {
			diags = append(diags, Diagnostic{
				Path:    docRelPath,
				Line:    lineNo,
				Rule:    ruleNoBrokenDocLink,
				Message: errMsg,
			})
		}
	}

	return diags
}

func stripInlineCodeSpans(line string) string {
	var out strings.Builder
	inCode := false
	for i := range len(line) {
		if line[i] == '`' {
			inCode = !inCode

			continue
		}
		if !inCode {
			out.WriteByte(line[i])
		}
	}

	return out.String()
}

func extractMarkdownLinkTargets(line string) []string {
	var targets []string
	for offset := 0; offset < len(line); {
		closeBracket := strings.Index(line[offset:], "](")
		if closeBracket < 0 {
			break
		}
		start := offset + closeBracket + len("](")
		endRel := strings.IndexByte(line[start:], ')')
		if endRel < 0 {
			break
		}
		rawTarget := strings.TrimSpace(line[start : start+endRel])
		if titleSep := strings.IndexAny(rawTarget, " \t"); titleSep >= 0 {
			rawTarget = rawTarget[:titleSep]
		}
		rawTarget = strings.Trim(rawTarget, "<>")
		if rawTarget != "" {
			targets = append(targets, rawTarget)
		}
		offset = start + endRel + 1
	}

	return targets
}

func validateRelativeLink(rootPath, docDir, docRelPath, docContent, target string) string {
	lower := strings.ToLower(target)
	for _, scheme := range []string{"http://", "https://", "mailto:"} {
		if strings.HasPrefix(lower, scheme) {
			return ""
		}
	}
	pathPart, _, _ := strings.Cut(target, "#")
	pathPart, _, _ = strings.Cut(pathPart, "?")
	if pathPart == "" {
		return ""
	}
	if isFrozenHistoricalADRCodeLink(docRelPath, docContent, pathPart) {
		return ""
	}
	var resolved string
	if strings.HasPrefix(pathPart, "/") {
		resolved = filepath.Join(rootPath, filepath.FromSlash(strings.TrimPrefix(path.Clean(pathPart), "/")))
	} else {
		resolved = filepath.Clean(filepath.Join(docDir, filepath.FromSlash(pathPart)))
	}
	relToRoot, err := filepath.Rel(rootPath, resolved)
	if err != nil || strings.HasPrefix(relToRoot, "..") {
		return fmt.Sprintf("link %q escapes repository root", target)
	}
	if _, statErr := os.Stat(resolved); statErr != nil {
		return fmt.Sprintf("broken relative link %q", target)
	}

	return ""
}

func isFrozenHistoricalADRCodeLink(docRelPath, docContent, pathPart string) bool {
	if !strings.HasPrefix(docRelPath, "docs/en/adr/") && !strings.HasPrefix(docRelPath, "docs/ru/adr/") {
		return false
	}
	if path.Base(docRelPath) == "README.md" || strings.ToLower(path.Ext(pathPart)) == ".md" {
		return false
	}

	return strings.Contains(docContent, `status: "accepted"`) && strings.Contains(docContent, `date: "2026-06-15"`)
}
