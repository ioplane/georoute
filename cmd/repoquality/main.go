// Command repoquality validates repository structure, bilingual documentation
// parity, Markdown fences/links, GitHub Actions immutability, linear commit
// history, mirror parity, public sanitization, and zero-AI-attribution rules.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/repoquality"
)

const (
	checkTimeout = 2 * time.Minute
	refPairParts = 2
)

var (
	errInvalidEqualRefs = errors.New("expected non-empty comma-separated ref pair <left>,<right>")
	errEmptyProfile     = errors.New("expected a coverage profile path")
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	opts, code := parseCLIOptions(args, stderr)
	if code != 0 {
		return code
	}

	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()

	report, err := repoquality.CheckRepository(ctx, opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "repoquality error: %v\n", err)

		return 1
	}

	for _, summary := range report.Coverage {
		_, _ = fmt.Fprintln(stdout, summary)
	}
	if len(report.Diagnostics) > 0 {
		return printFailureReport(stderr, report)
	}

	_, _ = fmt.Fprintf(
		stdout,
		"repoquality ok: %d tracked files (%d Go, %d Markdown, %d workflows)\n",
		report.TrackedFiles,
		report.GoFiles,
		report.MarkdownDocs,
		report.Workflows,
	)

	return 0
}

func parseCLIOptions(args []string, stderr io.Writer) (repoquality.Options, int) {
	var (
		root             string
		coverageProfile  string
		requireEqualRefs string
		equalRefsVisited bool
	)
	fs := flag.NewFlagSet("repoquality", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&root, "root", ".", "repository root directory")
	fs.Func("coverage-profile", "atomic coverage profile relative to the repository root", func(name string) error {
		if strings.TrimSpace(name) == "" {
			return errEmptyProfile
		}
		coverageProfile = name

		return nil
	})
	fs.StringVar(
		&requireEqualRefs,
		"require-equal-refs",
		"",
		"optional semicolon-separated list of <refA>,<refB> pairs that must resolve to identical commit SHAs",
	)
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if fs.NArg() != 0 {
			_, _ = fmt.Fprintf(stderr, "repoquality error: unexpected positional arguments %v\n", fs.Args())
		}

		return repoquality.Options{}, 2
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "require-equal-refs" {
			equalRefsVisited = true
		}
	})
	if equalRefsVisited && strings.TrimSpace(requireEqualRefs) == "" {
		_, _ = fmt.Fprintf(stderr, "repoquality flag error: %v\n", errInvalidEqualRefs)

		return repoquality.Options{}, 2
	}

	refPairs, err := parseEqualRefPairs(requireEqualRefs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "repoquality flag error: %v\n", err)

		return repoquality.Options{}, 2
	}

	return repoquality.Options{
		Root:               root,
		CoverageProfile:    coverageProfile,
		PullRequestBody:    os.Getenv("GEOROUTE_PR_BODY"),
		PullRequestHeadSHA: os.Getenv("GEOROUTE_PR_HEAD_SHA"),
		LinearHistoryBase:  repoquality.DefaultLinearHistoryBase,
		EqualRefs:          refPairs,
		CheckGitHistory:    true,
	}, 0
}

func printFailureReport(stderr io.Writer, report repoquality.Report) int {
	for _, d := range report.Diagnostics {
		_, _ = fmt.Fprintln(stderr, d.String())
	}
	_, _ = fmt.Fprintf(
		stderr,
		"repoquality failed: %d diagnostic(s) across %d tracked files (%d Go, %d Markdown, %d workflows)\n",
		len(report.Diagnostics),
		report.TrackedFiles,
		report.GoFiles,
		report.MarkdownDocs,
		report.Workflows,
	)

	return 1
}

func parseEqualRefPairs(raw string) ([]repoquality.RefPair, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if raw != "" {
			return nil, fmt.Errorf("%w: %q", errInvalidEqualRefs, raw)
		}

		return nil, nil
	}
	var pairs []repoquality.RefPair
	for entry := range strings.SplitSeq(trimmed, ";") {
		item := strings.TrimSpace(entry)
		if item == "" {
			return nil, fmt.Errorf("%w: empty entry in %q", errInvalidEqualRefs, raw)
		}
		parts := strings.Split(item, ",")
		if len(parts) != refPairParts {
			return nil, fmt.Errorf("%w: %q", errInvalidEqualRefs, item)
		}
		left := strings.TrimSpace(parts[0])
		right := strings.TrimSpace(parts[1])
		if left == "" || right == "" {
			return nil, fmt.Errorf("%w: %q", errInvalidEqualRefs, item)
		}
		pairs = append(pairs, repoquality.RefPair{Left: left, Right: right})
	}
	if len(pairs) == 0 {
		return nil, fmt.Errorf("%w: %q", errInvalidEqualRefs, raw)
	}

	return pairs, nil
}
