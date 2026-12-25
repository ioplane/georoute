package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const defaultVtyshBinary = "/usr/bin/vtysh"

var errFRRRolledBack = errors.New("frr reload failed and backup restored")

type (
	syntaxCheckFunc func(ctx context.Context, vtyshPath, candidatePath string) error
	frrReloadFunc   func(ctx context.Context, livePath, scriptPath string, timeout time.Duration) error
)

// applyOpts captures the configurable behavior of applyFRRConfigOpts.
type applyOpts struct {
	syntaxCheck      syntaxCheckFunc
	reload           frrReloadFunc
	frrReloadScript  string
	vtyshBinary      string
	frrReloadTimeout time.Duration
	skipReload       bool
	preValidated     bool
}

func (o applyOpts) resolvedVtysh() string {
	if o.vtyshBinary != "" {
		return o.vtyshBinary
	}

	return defaultVtyshBinary
}

func (o applyOpts) resolvedSyntaxCheck() syntaxCheckFunc {
	if o.syntaxCheck != nil {
		return o.syntaxCheck
	}

	return defaultFrrSyntaxCheck
}

func (o applyOpts) resolvedReload() frrReloadFunc {
	if o.reload != nil {
		return o.reload
	}

	return defaultFrrReload
}

// stageAndCheckFRRConfig writes newContents to a staging file in the target
// directory and runs `vtysh -C -f` without modifying livePath.
func stageAndCheckFRRConfig(ctx context.Context, livePath, newContents string, opts applyOpts) error {
	dir := filepath.Dir(livePath)
	tmp, err := os.CreateTemp(dir, filepath.Base(livePath)+".staging.*")
	if err != nil {
		return fmt.Errorf("create staging temp: %w", err)
	}
	stagedPath := tmp.Name()
	defer removeBestEffort(stagedPath)
	_, err = tmp.WriteString(newContents)
	if err != nil {
		closeBestEffort(tmp)

		return fmt.Errorf("write staging: %w", err)
	}
	err = tmp.Chmod(configFileMode)
	if err != nil {
		closeBestEffort(tmp)

		return fmt.Errorf("chmod staging: %w", err)
	}
	err = tmp.Close()
	if err != nil {
		return fmt.Errorf("close staging: %w", err)
	}

	err = opts.resolvedSyntaxCheck()(ctx, opts.resolvedVtysh(), stagedPath)
	if err != nil {
		return fmt.Errorf("syntax check: %w", err)
	}

	return nil
}

// applyFRRConfigOpts safely swaps an FRR config file in place and triggers a
// reload with byte-exact rollback on reload failure.
func applyFRRConfigOpts(ctx context.Context, livePath, newContents string, opts applyOpts) error {
	if opts.skipReload {
		return atomicWrite(livePath, []byte(newContents))
	}

	if !opts.preValidated {
		err := stageAndCheckFRRConfig(ctx, livePath, newContents, opts)
		if err != nil {
			return err
		}
	}

	backup, readErr := os.ReadFile(livePath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("read live for backup: %w", readErr)
	}

	// Detach commit + rollback from parent cancellation so SIGTERM mid-reload
	// never abandons the live config before rollback completes.
	timeout := opts.frrReloadTimeout
	if timeout <= 0 {
		timeout = defaultFrrReloadTimeout
	}
	const rollbackBudgetMultiplier = 2
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackBudgetMultiplier*timeout)
	defer cancel()

	err := atomicWrite(livePath, []byte(newContents))
	if err != nil {
		return fmt.Errorf("write live: %w", err)
	}

	reloadFn := opts.resolvedReload()
	reloadErr := reloadFn(commitCtx, livePath, opts.frrReloadScript, timeout)
	if reloadErr == nil {
		return nil
	}

	return rollbackFRRConfig(commitCtx, livePath, backup, reloadErr, reloadFn, opts.frrReloadScript, timeout)
}

func rollbackFRRConfig(
	ctx context.Context,
	livePath string,
	backup []byte,
	reloadErr error,
	reloadFn frrReloadFunc,
	scriptPath string,
	timeout time.Duration,
) error {
	if backup == nil {
		return fmt.Errorf("reload: %w (no backup to restore — fresh install path)", reloadErr)
	}
	restoreErr := atomicWrite(livePath, backup)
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

	return fmt.Errorf("%w: %w", errFRRRolledBack, reloadErr)
}

func defaultFrrSyntaxCheck(ctx context.Context, vtyshPath, path string) error {
	cmd := exec.CommandContext(ctx, vtyshPath, "-C", "-f", path)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = []string{envPATH}
	err := cmd.Run()
	if err != nil {
		return fmt.Errorf("vtysh -C: %w", err)
	}

	return nil
}

func defaultFrrReload(ctx context.Context, path, scriptPath string, timeout time.Duration) error {
	reloadCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(reloadCtx, scriptPath, "--reload", path)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = []string{envPATH}
	err := cmd.Run()
	if err != nil {
		return fmt.Errorf("frr-reload: %w", err)
	}

	return nil
}
