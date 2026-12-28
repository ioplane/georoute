package iosxe

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

const (
	probeScript         = "terminal length 0\nshow archive\nshow archive config rollback timer\nexit\n"
	rollbackTimerScript = "terminal length 0\nshow archive config rollback timer\nexit\n"
	confirmScript       = "terminal length 0\nconfigure confirm\nexit\n"
	revertScript        = "terminal length 0\nconfigure revert now\nexit\n"
	rollbackTimeout     = 5 * time.Second
	maxMargin           = 15 * time.Second
	marginDivisor       = 4
)

type applySession struct {
	now       func() time.Time
	logger    *slog.Logger
	candidate string
	want      ManagedState
	current   ManagedState
	cfg       Config
}

func (s *applySession) execute(ctx context.Context) error {
	if err := s.preflight(ctx); err != nil {
		return err
	}
	script := RenderApplyScript(s.cfg, s.candidate, s.current, s.want)
	if s.cfg.AllowUnsafeNoRevert {
		s.logger.WarnContext(ctx, "iosxe revert timer disabled by explicit operator override",
			slog.String("host", s.cfg.SSHHost))
		if err := s.apply(ctx, script, s.cfg.BeforeApply); err != nil {
			return err
		}
		if err := s.verify(ctx); err != nil {
			return err
		}
	} else if err := s.transaction(ctx, script); err != nil {
		return err
	}
	return s.save(ctx)
}

func (s *applySession) transaction(ctx context.Context, script string) error {
	duration := time.Duration(s.cfg.RevertTimerMinutes) * time.Minute
	window := duration - min(maxMargin, duration/marginDivisor)
	start := s.now()
	deadline := start.Add(window)
	tx, cancel := context.WithTimeout(ctx, window)
	defer cancel()

	check := func() error {
		if !s.now().Before(deadline) {
			return context.DeadlineExceeded
		}
		return tx.Err()
	}
	before := func() error {
		if s.cfg.BeforeApply != nil {
			if err := s.cfg.BeforeApply(); err != nil {
				return err
			}
		}
		return check()
	}
	if err := s.apply(tx, script, before); err != nil {
		return err
	}
	// Only a clean apply establishes ownership of the pending timer.
	if err := s.verify(tx); err != nil {
		if s.now().Before(start.Add(duration)) {
			s.rollback(ctx)
		}
		return err
	}
	if err := check(); err != nil {
		return err
	}
	err := s.confirm(tx, check)
	if err == nil {
		err = check()
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfirmUncertain, err)
	}
	return nil
}

func (s *applySession) confirm(ctx context.Context, check func() error) error {
	out, err := s.run(ctx, confirmScript, check)
	if err != nil {
		return err
	}
	if cliRejected(out.stdout) || cliRejected(out.stderr) {
		return ErrApplyRejected
	}
	timer, err := s.run(ctx, rollbackTimerScript, nil)
	if err != nil {
		return err
	}
	if cliRejected(timer.stderr) {
		return ErrRevertUnsupported
	}
	if err := verifyRollbackTimer(timer.stdout); err != nil {
		return err
	}
	return s.verify(ctx)
}

func (s *applySession) rollback(ctx context.Context) {
	restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	out, err := s.run(restore, revertScript, nil)
	if err != nil || cliRejected(out.stdout) || cliRejected(out.stderr) {
		s.logger.WarnContext(ctx, "iosxe explicit rollback unconfirmed", slog.String("host", s.cfg.SSHHost))
		return
	}
	s.logger.InfoContext(ctx, "iosxe explicit rollback accepted", slog.String("host", s.cfg.SSHHost))
}

func (s *applySession) preflight(ctx context.Context) error {
	want, err := targetState(s.cfg, s.candidate)
	if err != nil {
		return err
	}
	before, err := s.run(ctx, showScript, nil)
	if err != nil {
		return fmt.Errorf("iosxe ssh preflight: %w", err)
	}
	if cliRejected(before.stderr) {
		return fmt.Errorf("iosxe preflight: %w", ErrApplyRejected)
	}
	current, err := runningState(s.cfg, before.stdout)
	if err != nil {
		return fmt.Errorf("iosxe preflight: %w", err)
	}
	s.want = want
	s.current = current
	if s.cfg.AllowUnsafeNoRevert {
		return nil
	}
	out, err := s.run(ctx, probeScript, nil)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRevertUnsupported, err)
	}
	if cliRejected(out.stderr) {
		return ErrRevertUnsupported
	}
	return verifyRevertProbe(out.stdout)
}

func (s *applySession) apply(ctx context.Context, script string, check func() error) error {
	applied, err := s.run(ctx, script, check)
	if err != nil {
		return fmt.Errorf("iosxe ssh apply: %w", err)
	}
	if cliRejected(applied.stdout) || cliRejected(applied.stderr) {
		return ErrApplyRejected
	}
	return nil
}

func (s *applySession) verify(ctx context.Context) error {
	out, err := s.run(ctx, showScript, nil)
	if err != nil {
		return fmt.Errorf("iosxe ssh postcheck: %w", err)
	}
	if cliRejected(out.stderr) {
		return ErrApplyRejected
	}
	if err = VerifyApplyOutput(s.cfg, s.want, out.stdout); err != nil {
		return err
	}
	s.logger.InfoContext(ctx, "iosxe apply postcheck passed",
		slog.String("host", s.cfg.SSHHost),
		slog.String("prefix_list", s.cfg.PrefixList),
		slog.String("route_map", s.cfg.RouteMap),
		slog.Bool("save_config", s.cfg.SaveConfig))

	return nil
}

func (s *applySession) save(ctx context.Context) error {
	if !s.cfg.SaveConfig {
		return nil
	}

	out, err := s.run(ctx, "terminal length 0\nwrite memory\nexit\n", nil)
	if err != nil {
		return fmt.Errorf("iosxe ssh save: %w", err)
	}

	if cliRejected(out.stderr) {
		return ErrSaveRejected
	}

	return VerifySaveOutput(out.stdout)
}
