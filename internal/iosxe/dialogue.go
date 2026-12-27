package iosxe

import (
	"fmt"
	"log/slog"
)

type scriptRunner func(string, func() error) (shellResult, error)

type applySession struct {
	run       scriptRunner
	probe     func() error
	confirm   func() error
	logger    *slog.Logger
	candidate string
	want      ManagedState
	current   ManagedState
	cfg       Config
}

func runScripts(cfg Config, candidate string, logger *slog.Logger, run scriptRunner) error {
	session := applySession{cfg: cfg, candidate: candidate, logger: logger, run: run}

	return session.execute()
}

func (s *applySession) execute() error {
	if err := s.preflight(); err != nil {
		return err
	}
	if err := s.apply(); err != nil {
		return err
	}
	if err := s.verify(); err != nil {
		return err
	}
	// Plain configuration mode requires no explicit confirmation.
	if s.confirm != nil {
		if err := s.confirm(); err != nil {
			return err
		}
	}

	return s.save()
}

func (s *applySession) preflight() error {
	want, err := targetState(s.cfg, s.candidate)
	if err != nil {
		return err
	}
	before, err := s.run(showScript, nil)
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
	if s.probe != nil {
		return s.probe()
	}

	return nil
}

func (s *applySession) apply() error {
	script := RenderApplyScript(s.cfg, s.candidate, s.current, s.want)
	applied, err := s.run(script, s.cfg.BeforeApply)
	if err != nil {
		return fmt.Errorf("iosxe ssh apply: %w", err)
	}
	if cliRejected(applied.stdout) || cliRejected(applied.stderr) {
		return ErrApplyRejected
	}

	return nil
}

func (s *applySession) verify() error {
	out, err := s.run(showScript, nil)
	if err != nil {
		return fmt.Errorf("iosxe ssh postcheck: %w", err)
	}
	if cliRejected(out.stderr) {
		return ErrApplyRejected
	}
	if err = VerifyApplyOutput(s.cfg, s.want, out.stdout); err != nil {
		return err
	}
	s.logger.Info("iosxe apply postcheck passed",
		slog.String("host", s.cfg.SSHHost),
		slog.String("prefix_list", s.cfg.PrefixList),
		slog.String("route_map", s.cfg.RouteMap),
		slog.Bool("save_config", s.cfg.SaveConfig))

	return nil
}

func (s *applySession) save() error {
	if !s.cfg.SaveConfig {
		return nil
	}

	out, err := s.run("terminal length 0\nwrite memory\nexit\n", nil)
	if err != nil {
		return fmt.Errorf("iosxe ssh save: %w", err)
	}

	if cliRejected(out.stderr) {
		return ErrSaveRejected
	}

	return VerifySaveOutput(out.stdout)
}
