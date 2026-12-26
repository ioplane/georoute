package frr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const maxConfigBytes = 8 << 20

type commandRunner func(ctx context.Context, input, binary string, args ...string) ([]byte, error)

type boundedOutput struct {
	data []byte
}

func (out *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > maxConfigBytes-len(out.data) {
		return 0, fmt.Errorf("%w: command output exceeds %d bytes", ErrInvalidConfig, maxConfigBytes)
	}

	out.data = append(out.data, p...)

	return len(p), nil
}

func runCommand(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
	var out boundedOutput
	cmd := exec.CommandContext(ctx, binary, args...)
	// Stop frr-reload.py and its vtysh children together before reading back partial state.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL); err != nil {
			if errors.Is(err, unix.ESRCH) {
				return os.ErrProcessDone
			}

			return fmt.Errorf("cancel process group: %w", err)
		}

		return nil
	}
	cmd.Env = []string{envPATH}
	cmd.WaitDelay = time.Second
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("run %s: %w", binary, err)
	}

	return out.data, nil
}

func (tx *transaction) frrCommand(ctx context.Context, binary string, args ...string) ([]byte, error) {
	timeout := tx.cfg.ReloadTimeout
	if timeout <= 0 {
		timeout = DefaultReloadTimeout
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := tx.run(cmdCtx, "", binary, args...)
	if err = errors.Join(err, cmdCtx.Err()); err != nil {
		return nil, fmt.Errorf("FRR command %s: %w", binary, err)
	}

	return out, nil
}

func (tx *transaction) vtysh() string {
	if tx.cfg.VtyshBinary == "" {
		return DefaultVtyshBinary
	}

	return tx.cfg.VtyshBinary
}

// StageAndCheckConfig validates the complete candidate without modifying frr.conf.
func (tx *transaction) StageAndCheckConfig(ctx context.Context, next string) error {
	if len(next) > maxConfigBytes {
		return fmt.Errorf("%w: candidate exceeds %d bytes", ErrInvalidConfig, maxConfigBytes)
	}
	if err := tx.runStaged(ctx, next, "-C", "-f"); err != nil {
		return fmt.Errorf("syntax check vtysh -C: %w", err)
	}

	return nil
}

func (tx *transaction) runStaged(ctx context.Context, text string, args ...string) error {
	tmp, err := os.CreateTemp(filepath.Dir(tx.cfg.ConfPath), ".georoute-*")
	if err != nil {
		return fmt.Errorf("create staging temp: %w", err)
	}
	tmpPath := tmp.Name()
	_, writeErr := tmp.WriteString(text)
	if err = errors.Join(writeErr, tmp.Close()); err != nil {
		err = fmt.Errorf("write staging: %w", err)
	} else {
		_, err = tx.frrCommand(ctx, tx.vtysh(), append(args, tmpPath)...)
	}
	if removeErr := os.Remove(tmpPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return errors.Join(err, fmt.Errorf("remove staging file: %w", removeErr))
	}

	return err
}

func (tx *transaction) reload(ctx context.Context) error {
	_, err := tx.frrCommand(ctx, tx.cfg.ReloadScript, "--reload", tx.cfg.ConfPath)
	if err != nil {
		return fmt.Errorf("frr-reload: %w", err)
	}

	return nil
}

func (tx *transaction) syncRuntime(ctx context.Context, current, target networks, force bool) error {
	batch := tx.routers.batch(tx.cfg.RouteMap, current, target, force)
	if batch == "" {
		return nil
	}
	if err := tx.runStaged(ctx, batch, "-f"); err != nil {
		return fmt.Errorf("vtysh batch: %w", err)
	}

	return nil
}
