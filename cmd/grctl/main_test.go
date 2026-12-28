package main

import (
	"testing"

	"go.uber.org/goleak"
)

func TestRun(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if run([]string{"version"}) != 0 || run([]string{"bad"}) != 2 {
		t.Fatal("exit status")
	}
}
