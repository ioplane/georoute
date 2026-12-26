package frr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/ioplane/georoute/internal/fsio"
)

const rollbackBudgetMultiplier = 2

// ErrRolledBack indicates frr-reload failed and the previous live frr.conf was restored.
var ErrRolledBack = errors.New("frr reload failed and backup restored")

type (
	// SyntaxCheckFunc validates a staged FRR configuration candidate via vtysh -C.
	SyntaxCheckFunc func(ctx context.Context, vtyshPath, candidatePath string) error
	// ReloadFunc applies a candidate FRR configuration to the running daemon.
	ReloadFunc func(ctx context.Context, livePath, scriptPath string, timeout time.Duration) error
)

// ApplyOpts configures StageAndCheckConfig and ApplyConfigOpts.
type ApplyOpts struct {
	SyntaxCheck   SyntaxCheckFunc
	Reload        ReloadFunc
	ReloadScript  string
	VtyshBinary   string
	ReloadTimeout time.Duration
	SkipReload    bool
	PreValidated  bool
}

func (o ApplyOpts) resolvedVtysh() string {
	if o.VtyshBinary != "" {
		return o.VtyshBinary
	}

	return DefaultVtyshBinary
}

func (o ApplyOpts) resolvedSyntaxCheck() SyntaxCheckFunc {
	if o.SyntaxCheck != nil {
		return o.SyntaxCheck
	}

	return defaultSyntaxCheck
}

func (o ApplyOpts) resolvedReload() ReloadFunc {
	if o.Reload != nil {
		return o.Reload
	}

	return defaultReload
}

// StageAndCheckConfig writes newContents to a sibling staging file and runs
// `vtysh -C -f` without modifying livePath.
func StageAndCheckConfig(ctx context.Context, livePath, newContents string, opts ApplyOpts) error {
	dir := filepath.Dir(livePath)
	tmp, err := os.CreateTemp(dir, filepath.Base(livePath)+".staging.*")
	if err != nil {
		return fmt.Errorf("create staging temp: %w", err)
	}
	stagedPath := tmp.Name()
	defer fsio.RemoveQuietly(stagedPath)

	if _, err := tmp.WriteString(newContents); err != nil {
		fsio.CloseQuietly(tmp)

		return fmt.Errorf("write staging: %w", err)
	}
	if err := tmp.Chmod(fsio.DefaultConfigMode); err != nil {
		fsio.CloseQuietly(tmp)

		return fmt.Errorf("chmod staging: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close staging: %w", err)
	}

	if err := opts.resolvedSyntaxCheck()(ctx, opts.resolvedVtysh(), stagedPath); err != nil {
		return fmt.Errorf("syntax check: %w", err)
	}

	return nil
}

// ApplyConfigOpts atomically swaps livePath and runs frr-reload with byte-exact
// rollback on reload failure.
func ApplyConfigOpts(ctx context.Context, livePath, newContents string, opts ApplyOpts) error {
	if opts.SkipReload {
		if err := fsio.AtomicWrite(livePath, []byte(newContents)); err != nil {
			return fmt.Errorf("write live without reload: %w", err)
		}

		return nil
	}

	if !opts.PreValidated {
		if err := StageAndCheckConfig(ctx, livePath, newContents, opts); err != nil {
			return err
		}
	}

	backup, readErr := os.ReadFile(livePath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("read live for backup: %w", readErr)
	}

	timeout := opts.ReloadTimeout
	if timeout <= 0 {
		timeout = DefaultReloadTimeout
	}
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackBudgetMultiplier*timeout)
	defer cancel()

	if err := fsio.AtomicWrite(livePath, []byte(newContents)); err != nil {
		return fmt.Errorf("write live: %w", err)
	}

	reloadFn := opts.resolvedReload()
	reloadErr := reloadFn(commitCtx, livePath, opts.ReloadScript, timeout)
	if reloadErr == nil {
		return nil
	}

	return rollbackConfig(commitCtx, livePath, backup, reloadErr, reloadFn, opts.ReloadScript, timeout)
}

func rollbackConfig(
	ctx context.Context,
	livePath string,
	backup []byte,
	reloadErr error,
	reloadFn ReloadFunc,
	scriptPath string,
	timeout time.Duration,
) error {
	if backup == nil {
		return fmt.Errorf("reload: %w (no backup to restore — fresh install path)", reloadErr)
	}
	restoreErr := fsio.AtomicWrite(livePath, backup)
	if restoreErr != nil {
		return errors.Join(
			fmt.Errorf("reload: %w", reloadErr),
			fmt.Errorf("restore: %w", restoreErr),
		)
	}
	rollbackReloadErr := reloadFn(ctx, livePath, scriptPath, timeout)
	if rollbackReloadErr != nil {
		return errors.Join(
			fmt.Errorf("reload: %w", reloadErr),
			fmt.Errorf("rollback reload: %w", rollbackReloadErr),
		)
	}

	return fmt.Errorf("%w: %w", ErrRolledBack, reloadErr)
}

func defaultSyntaxCheck(ctx context.Context, vtyshPath, path string) error {
	cmd := exec.CommandContext(ctx, vtyshPath, "-C", "-f", path)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = []string{envPATH}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("vtysh -C: %w", err)
	}

	return nil
}

func defaultReload(ctx context.Context, path, scriptPath string, timeout time.Duration) error {
	reloadCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(reloadCtx, scriptPath, "--reload", path)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = []string{envPATH}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("frr-reload: %w", err)
	}

	return nil
}
