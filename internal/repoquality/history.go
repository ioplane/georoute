package repoquality

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

const (
	// DefaultLinearHistoryBase is the final historical merge commit on main prior
	// to enforcing strict single-parent fast-forward history across both remotes.
	DefaultLinearHistoryBase = "e2292a4267899017e2678b91e155d821f3022522"

	ruleLinearGitHistory     = "linear-git-history"
	ruleNoInternalCommitMeta = "no-internal-commit-metadata"
	ruleMirrorRefParity      = "mirror-ref-parity"

	commitRecordParts = 3
	syntheticMergeLen = 2
)

var internalTrackerDirectiveRe = regexp.MustCompile(
	`(?i)\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|implement[sd]?|related\s+to|part\s+of|refs?)\s+#[0-9]+\b`,
)

// RefPair names two Git revision references that must resolve to the identical commit SHA.
type RefPair struct {
	Left  string
	Right string
}

func checkLinearAndSanitizedCommits(ctx context.Context, root string, opts Options) ([]Diagnostic, error) {
	shallow, err := isShallowRepository(ctx, root)
	if err != nil {
		return nil, err
	}
	if shallow {
		return []Diagnostic{{
			Path:    sourceGitHistory,
			Line:    1,
			Rule:    ruleLinearGitHistory,
			Message: "shallow git clone cannot verify linear history; check out with fetch-depth: 0",
		}}, nil
	}

	targetSHA, targetDiags := resolveLinearTargetSHA(ctx, root, opts.PullRequestHeadSHA)
	if len(targetDiags) > 0 {
		return targetDiags, nil
	}

	revRange, rangeDiags := resolveLinearHistoryRange(
		ctx, root, opts.LinearHistoryBase, targetSHA, opts.AllowSyntheticRoot,
	)
	if len(rangeDiags) > 0 {
		return rangeDiags, nil
	}

	out, err := runGitStdout(
		ctx,
		root,
		"log",
		"-z",
		revRange,
		"--format=%H%n%P%n%B",
	)
	if err != nil {
		return nil, fmt.Errorf("git log %s: %w", revRange, err)
	}

	return parseNULCommitRecords(out), nil
}

func resolveLinearTargetSHA(ctx context.Context, root, prHeadRaw string) (string, []Diagnostic) {
	headSHA, err := resolveCommitSHA(ctx, root, "HEAD")
	if err != nil {
		return "", []Diagnostic{{
			Path:    sourceGitHistory,
			Line:    1,
			Rule:    ruleLinearGitHistory,
			Message: fmt.Sprintf("unable to resolve HEAD commit: %v", err),
		}}
	}
	trimmedPR := strings.TrimSpace(prHeadRaw)
	if trimmedPR == "" {
		return headSHA, nil
	}

	prSHA, err := resolveCommitSHA(ctx, root, trimmedPR)
	if err != nil {
		return "", []Diagnostic{{
			Path:    sourceGitHistory,
			Line:    1,
			Rule:    ruleLinearGitHistory,
			Message: fmt.Sprintf("unable to resolve pull request HEAD %q: %v", trimmedPR, err),
		}}
	}
	if prSHA == headSHA {
		return prSHA, nil
	}

	// On GitHub pull_request events, actions/checkout checks out refs/pull/<N>/merge,
	// whose second parent must be the pull request HEAD commit.
	parentsOut, err := runGitStdout(ctx, root, "log", "-1", "--format=%P", headSHA)
	if err != nil {
		return "", []Diagnostic{{
			Path:    sourceGitHistory,
			Line:    1,
			Rule:    ruleLinearGitHistory,
			Message: fmt.Sprintf("unable to inspect HEAD parents: %v", err),
		}}
	}
	parents := strings.Fields(parentsOut)
	if len(parents) != syntheticMergeLen || parents[1] != prSHA {
		return "", []Diagnostic{{
			Path: sourceGitHistory,
			Line: 1,
			Rule: ruleLinearGitHistory,
			Message: fmt.Sprintf(
				"pull request HEAD %s does not match checked-out merge commit %s parents %v",
				prSHA,
				headSHA,
				parents,
			),
		}}
	}

	return prSHA, nil
}

func resolveLinearHistoryRange(
	ctx context.Context,
	root, baseCommit, targetSHA string,
	allowSyntheticRoot bool,
) (string, []Diagnostic) {
	trimmed := strings.TrimSpace(baseCommit)
	if trimmed == "" {
		trimmed = DefaultLinearHistoryBase
	}
	if allowSyntheticRoot && strings.EqualFold(trimmed, "ROOT") {
		return targetSHA, nil
	}
	baseSHA, err := resolveCommitSHA(ctx, root, trimmed)
	if err != nil {
		return "", []Diagnostic{{
			Path:    sourceGitHistory,
			Line:    1,
			Rule:    ruleLinearGitHistory,
			Message: fmt.Sprintf("linear-history anchor %q is missing from repository history: %v", trimmed, err),
		}}
	}
	if !gitIsAncestor(ctx, root, baseSHA, targetSHA) {
		return "", []Diagnostic{{
			Path: sourceGitHistory,
			Line: 1,
			Rule: ruleLinearGitHistory,
			Message: fmt.Sprintf(
				"linear-history anchor %s is not an ancestor of %s",
				baseSHA,
				targetSHA,
			),
		}}
	}

	return baseSHA + ".." + targetSHA, nil
}

func parseNULCommitRecords(raw string) []Diagnostic {
	trimmed := strings.TrimSuffix(raw, "\x00")
	if strings.TrimSpace(trimmed) == "" {
		return nil
	}
	var diags []Diagnostic
	records := strings.Split(trimmed, "\x00")
	for idx, rec := range records {
		lineNo := idx + 1
		clean := strings.TrimPrefix(rec, "\n")
		if strings.TrimSpace(clean) == "" {
			continue
		}
		diags = append(diags, inspectLinearCommitRecord(clean, lineNo)...)
	}

	return diags
}

func inspectLinearCommitRecord(rec string, lineNo int) []Diagnostic {
	parts := strings.SplitN(rec, "\n", commitRecordParts)
	if len(parts) < commitRecordParts {
		return []Diagnostic{{
			Path:    sourceGitHistory,
			Line:    lineNo,
			Rule:    ruleLinearGitHistory,
			Message: "malformed git log commit record while verifying linear history",
		}}
	}
	sha := strings.TrimSpace(parts[0])
	parents := strings.Fields(parts[1])
	body := parts[2]

	var diags []Diagnostic
	if len(parents) > 1 {
		diags = append(diags, Diagnostic{
			Path: sourceGitHistory,
			Line: lineNo,
			Rule: ruleLinearGitHistory,
			Message: fmt.Sprintf(
				"merge commit %s has %d parents; fast-forward single-parent history is required",
				sha,
				len(parents),
			),
		})
	}
	if reason := findInternalCommitMetadata(body); reason != "" {
		diags = append(diags, Diagnostic{
			Path:    sourceGitHistory,
			Line:    lineNo,
			Rule:    ruleNoInternalCommitMeta,
			Message: fmt.Sprintf("commit %s contains forbidden internal tracker metadata (%s)", sha, reason),
		})
	}

	return diags
}

func findInternalCommitMetadata(body string) string {
	if match := internalTrackerDirectiveRe.FindString(body); match != "" {
		return strings.TrimSpace(match)
	}
	lower := strings.ToLower(body)
	for _, prefix := range []string{
		"workflow::",
		"agent::",
		"priority::",
		"component::",
		"type::",
		"project::",
		"epic-status::",
		"wave::",
		"health::",
		"needs-owner-approval",
		"beads:",
	} {
		if strings.Contains(lower, prefix) {
			return prefix
		}
	}

	return ""
}

// CheckEqualRefs verifies that each pair of Git references exists and resolves
// to the exact same commit object ID.
func CheckEqualRefs(ctx context.Context, root string, pairs []RefPair) ([]Diagnostic, error) {
	resolvedRoot, err := resolveRoot(root)
	if err != nil {
		return nil, err
	}

	var diags []Diagnostic
	for idx, pair := range pairs {
		leftRef := strings.TrimSpace(pair.Left)
		rightRef := strings.TrimSpace(pair.Right)
		lineNo := idx + 1
		if leftRef == "" || rightRef == "" {
			diags = append(diags, Diagnostic{
				Path:    sourceGitRefs,
				Line:    lineNo,
				Rule:    ruleMirrorRefParity,
				Message: "mirror parity check requires two non-empty git ref names",
			})

			continue
		}
		leftSHA, leftErr := resolveCommitSHA(ctx, resolvedRoot, leftRef)
		if leftErr != nil {
			diags = append(diags, Diagnostic{
				Path:    sourceGitRefs,
				Line:    lineNo,
				Rule:    ruleMirrorRefParity,
				Message: fmt.Sprintf("unable to resolve ref %q: %v", leftRef, leftErr),
			})

			continue
		}
		rightSHA, rightErr := resolveCommitSHA(ctx, resolvedRoot, rightRef)
		if rightErr != nil {
			diags = append(diags, Diagnostic{
				Path:    sourceGitRefs,
				Line:    lineNo,
				Rule:    ruleMirrorRefParity,
				Message: fmt.Sprintf("unable to resolve ref %q: %v", rightRef, rightErr),
			})

			continue
		}
		if leftSHA != rightSHA {
			diags = append(diags, Diagnostic{
				Path: sourceGitRefs,
				Line: lineNo,
				Rule: ruleMirrorRefParity,
				Message: fmt.Sprintf(
					"mirror divergence detected: %s (%s) != %s (%s)",
					leftRef,
					leftSHA,
					rightRef,
					rightSHA,
				),
			})
		}
	}

	return diags, nil
}

func isShallowRepository(ctx context.Context, root string) (bool, error) {
	out, err := runGitStdout(ctx, root, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return false, fmt.Errorf("git rev-parse --is-shallow-repository: %w", err)
	}

	return strings.TrimSpace(out) == "true", nil
}

func gitIsAncestor(ctx context.Context, root, ancestorSHA, descendantSHA string) bool {
	cmd := exec.CommandContext(
		ctx,
		"git",
		"-c", "safe.directory=*",
		"-c", "core.fsmonitor=false",
		"merge-base", "--is-ancestor", ancestorSHA, descendantSHA,
	)
	cmd.Dir = root

	return cmd.Run() == nil
}

func resolveCommitSHA(ctx context.Context, root, rev string) (string, error) {
	out, err := runGitStdout(ctx, root, "rev-parse", "--verify", "--quiet", rev+"^{commit}")
	if err != nil {
		return "", err
	}

	return strings.TrimSpace(out), nil
}

func runGitStdout(ctx context.Context, root string, args ...string) (string, error) {
	fullArgs := append([]string{"-c", "safe.directory=*", "-c", "core.fsmonitor=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = root
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%w (%s)", err, strings.TrimSpace(errBuf.String()))
	}

	return string(out), nil
}
