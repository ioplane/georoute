package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestRunCLIExitCodes(t *testing.T) {
	t.Parallel()

	var out, errBuf bytes.Buffer
	if code := run([]string{"--unknown-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown flag code = %d, want 2", code)
	}

	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Pavel Lavrukhin",
			"GIT_AUTHOR_EMAIL=46395539+dantte-lp@users.noreply.github.com",
			"GIT_COMMITTER_NAME=Pavel Lavrukhin",
			"GIT_COMMITTER_EMAIL=46395539+dantte-lp@users.noreply.github.com",
		)
		if raw, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, raw)
		}
	}
	git("init", "-b", "main")
	if err := os.MkdirAll(filepath.Join(dir, "cmd", "georoute"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cmd", "georoute", "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "cmd/georoute/main.go")
	git("commit", "-m", "chore: clean test repo")

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--root=" + dir}, &out, &errBuf); code != 0 {
		t.Fatalf("clean repo code = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "repoquality ok:") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	// Add an untagged Markdown fence and verify non-zero exit code.
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Doc\n\n```\nbad\n```\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "README.md")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--root=" + dir}, &out, &errBuf); code != 1 {
		t.Fatalf("invalid repo code = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "no-untagged-code-fence") {
		t.Fatalf("expected diagnostic in stderr, got: %s", errBuf.String())
	}
}
