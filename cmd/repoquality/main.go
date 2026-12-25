// Command repoquality validates repository structure, bilingual documentation
// parity, Markdown fences/links, GitHub Actions immutability, public
// sanitization, and zero-AI-attribution rules.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ioplane/georoute/internal/repoquality"
)

const checkTimeout = 2 * time.Minute

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	var (
		root        string
		checkGitLog bool
	)
	fs := flag.NewFlagSet("repoquality", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&root, "root", ".", "repository root directory")
	fs.BoolVar(&checkGitLog, "check-git-history", true, "inspect full git commit history")
	err := fs.Parse(args)
	if err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()

	report, err := repoquality.CheckRepository(ctx, repoquality.Options{
		Root:            root,
		PullRequestBody: os.Getenv("GEOROUTE_PR_BODY"),
		CheckGitHistory: checkGitLog,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "repoquality error: %v\n", err)

		return 1
	}

	if len(report.Diagnostics) > 0 {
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
