package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var (
	errTestSyntax        = errors.New("vtysh: % Unknown command")
	errTestReloadPrimary = errors.New("frr-reload exit 1")
	errTestReloadSecond  = errors.New("frr-reload exit 2")
)

const testFilePerm os.FileMode = 0o600

//nolint:govet // fieldalignment is informal for test-only stubs
type fakeFrrEnv struct {
	reloadErrs    []error
	reloadedPaths []string
	syntaxErr     error
	syntaxCalls   int
	reloadCalls   int
}

func (env *fakeFrrEnv) opts(skipReload bool) applyOpts {
	return applyOpts{
		skipReload:       skipReload,
		frrReloadScript:  defaultFrrReloadScript,
		vtyshBinary:      defaultVtyshBinary,
		frrReloadTimeout: time.Second,
		syntaxCheck: func(_ context.Context, _, _ string) error {
			env.syntaxCalls++

			return env.syntaxErr
		},
		reload: func(_ context.Context, path, _ string, _ time.Duration) error {
			env.reloadCalls++
			env.reloadedPaths = append(env.reloadedPaths, path)
			if env.reloadCalls-1 < len(env.reloadErrs) {
				return env.reloadErrs[env.reloadCalls-1]
			}

			return nil
		},
	}
}

func TestApplyFRRConfig_HappyPath(t *testing.T) {
	t.Parallel()
	env := &fakeFrrEnv{}

	dir := t.TempDir()
	live := filepath.Join(dir, "frr.conf")
	err := os.WriteFile(live, []byte("old contents\n"), testFilePerm)
	if err != nil {
		t.Fatalf("seed live config: %v", err)
	}

	err = applyFRRConfigOpts(context.Background(), live, "new contents\n", env.opts(false))
	if err != nil {
		t.Fatalf("applyFRRConfigOpts: %v", err)
	}

	got, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("read live: %v", err)
	}
	if string(got) != "new contents\n" {
		t.Errorf("live config not updated: %q", got)
	}
	if env.syntaxCalls != 1 || env.reloadCalls != 1 {
		t.Errorf("expected 1 syntax + 1 reload, got %d / %d", env.syntaxCalls, env.reloadCalls)
	}
}

func TestApplyFRRConfig_SyntaxFailureLeavesLiveUntouched(t *testing.T) {
	t.Parallel()
	env := &fakeFrrEnv{syntaxErr: errTestSyntax}

	dir := t.TempDir()
	live := filepath.Join(dir, "frr.conf")
	err := os.WriteFile(live, []byte("good contents\n"), testFilePerm)
	if err != nil {
		t.Fatalf("seed live config: %v", err)
	}

	err = applyFRRConfigOpts(context.Background(), live, "bogus contents\n", env.opts(false))
	if !errors.Is(err, errTestSyntax) {
		t.Fatalf("expected errTestSyntax wrapped, got %v", err)
	}

	got, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("read live: %v", err)
	}
	if string(got) != "good contents\n" {
		t.Errorf("live config touched on syntax failure: %q", got)
	}
	if env.reloadCalls != 0 {
		t.Errorf("frr-reload should not be called when syntax check fails (got %d)", env.reloadCalls)
	}
}

func TestApplyFRRConfig_ReloadFailureRestoresBackup(t *testing.T) {
	t.Parallel()
	env := &fakeFrrEnv{reloadErrs: []error{errTestReloadPrimary, nil}}

	dir := t.TempDir()
	live := filepath.Join(dir, "frr.conf")
	err := os.WriteFile(live, []byte("good contents\n"), testFilePerm)
	if err != nil {
		t.Fatalf("seed live config: %v", err)
	}

	err = applyFRRConfigOpts(context.Background(), live, "new contents\n", env.opts(false))
	if err == nil {
		t.Fatal("expected error when frr-reload fails")
	}
	if !errors.Is(err, errTestReloadPrimary) || !errors.Is(err, errFRRRolledBack) {
		t.Errorf("expected errTestReloadPrimary + errFRRRolledBack wrapped, got %v", err)
	}

	got, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("read live: %v", err)
	}
	if string(got) != "good contents\n" {
		t.Errorf("backup not restored: %q", got)
	}
	if env.reloadCalls != 2 {
		t.Errorf("expected 2 reload calls (apply + rollback), got %d", env.reloadCalls)
	}
}

func TestApplyFRRConfig_DoubleReloadFailureJoinsErrors(t *testing.T) {
	t.Parallel()
	env := &fakeFrrEnv{reloadErrs: []error{errTestReloadPrimary, errTestReloadSecond}}

	dir := t.TempDir()
	live := filepath.Join(dir, "frr.conf")
	err := os.WriteFile(live, []byte("good contents\n"), testFilePerm)
	if err != nil {
		t.Fatalf("seed live config: %v", err)
	}

	err = applyFRRConfigOpts(context.Background(), live, "new contents\n", env.opts(false))
	if err == nil {
		t.Fatal("expected error on double failure")
	}
	if !errors.Is(err, errTestReloadPrimary) {
		t.Errorf("primary error not preserved: %v", err)
	}
	if !errors.Is(err, errTestReloadSecond) {
		t.Errorf("rollback error not preserved: %v", err)
	}
}

func TestApplyFRRConfig_SkipsReloadWhenDisabled(t *testing.T) {
	t.Parallel()
	env := &fakeFrrEnv{}

	dir := t.TempDir()
	live := filepath.Join(dir, "frr.conf")
	err := os.WriteFile(live, []byte("old\n"), testFilePerm)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}

	err = applyFRRConfigOpts(context.Background(), live, "new\n", env.opts(true))
	if err != nil {
		t.Fatalf("applyFRRConfigOpts: %v", err)
	}
	got, _ := os.ReadFile(live)
	if string(got) != "new\n" {
		t.Errorf("file not written: %q", got)
	}
	if env.syntaxCalls != 0 || env.reloadCalls != 0 {
		t.Errorf("expected 0 syntax + 0 reload, got %d / %d", env.syntaxCalls, env.reloadCalls)
	}
}
